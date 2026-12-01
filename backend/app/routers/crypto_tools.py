"""Login-free iLovePDF-style Pure Cryptography & Shamir Secret Sharing API routes."""
from __future__ import annotations

import base64
import hmac
import json
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, Query, UploadFile
from fastapi.responses import Response
from pathlib import Path
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from .. import audit, crypto, custodian_client, vault
from ..config import settings
from ..database import get_db
from ..models import ClusterVaultShare

router = APIRouter(prefix="/api/tools", tags=["crypto-tools"])

_CUSTODIAN_MAP = (
    (3, "legal"),
    (4, "dpo"),
    (5, "audit"),
)
_CLUSTER_USER_ID = "public-vault"


class SplitSecretRequest(BaseModel):
    secret: str = Field(..., min_length=1, max_length=65536)
    threshold: int = Field(default=3, ge=2, le=10)
    total_shares: int = Field(default=5, ge=2, le=10)
    label: str = Field(default="secret", max_length=120)


class CombineSecretRequest(BaseModel):
    shares: list[str] = Field(..., min_length=1, max_length=16)
    threshold: int | None = Field(default=None, ge=2, le=10)
    secret_id: str | None = Field(default=None, max_length=64)
    commitments: dict[str, str] | None = None
    dek_check: str | None = Field(default=None, max_length=128)


async def _read_container_arg(container: UploadFile | None, container_json: str | None) -> bytes | str:
    if container is not None:
        raw = await container.read()
        if not raw:
            raise HTTPException(400, "Uploaded .privora container is empty")
        if len(raw) > settings.MAX_UPLOAD_BYTES * 2:
            raise HTTPException(413, "Container exceeds maximum allowed size")
        return raw
    if container_json and container_json.strip():
        return container_json.strip()
    raise HTTPException(400, "Please upload a .privora container file or provide container_json")


def _wrap_main_share(package_id: str, share: dict) -> str:
    aad = f"cluster-share-v1:{package_id}:{share['x']}".encode("utf-8")
    blob = crypto.encrypt(crypto.server_share_key(), share["value"], aad)
    return json.dumps(blob)


def _unwrap_main_share(package_id: str, share_x: int, wrapped_json: str) -> dict:
    blob = json.loads(wrapped_json)
    aad = f"cluster-share-v1:{package_id}:{share_x}".encode("utf-8")
    val = crypto.decrypt(crypto.server_share_key(), blob, aad)
    return {"x": int(share_x), "value": val}


@router.get("/cluster")
def get_cluster_status(db: Session = Depends(get_db)):
    """Report live health of the 5-holder distributed Shamir topology (Owner + Main + 3 Custodian nodes)."""
    remotes = custodian_client.cluster_status()
    online_remotes = sum(1 for r in remotes if r.get("online"))
    main_count = db.query(ClusterVaultShare).count()
    return {
        "scheme": "Shamir Secret Sharing GF(256) + AES-256-GCM",
        "default_threshold": settings.SECRET_SHARING_THRESHOLD,
        "default_total": settings.SECRET_SHARING_TOTAL,
        "strict_http": settings.CUSTODIAN_STRICT_HTTP,
        "distributed_ready": online_remotes >= 2,
        "nodes": [
            {
                "share_index": 1,
                "custodian_id": "owner",
                "name": "Owner Client / Browser (Share #1)",
                "online": True,
                "transport": "client-download",
                "endpoint": "user-device",
                "note": "Returned only to the user; zero copy kept on any server.",
            },
            {
                "share_index": 2,
                "custodian_id": "main",
                "name": "Main Server Vault (:8000)",
                "online": True,
                "transport": "local-vault",
                "endpoint": ":8000",
                "stored_shares": main_count,
                "note": "Holds Share #2 only in Distributed mode; 0 shares stored in Stateless mode.",
            },
            *[
                {
                    "share_index": 3 + idx,
                    **node,
                }
                for idx, node in enumerate(remotes)
            ],
        ],
    }


@router.post("/encrypt")
async def encrypt_tool(
    file: UploadFile | None = File(None),
    text: str | None = Form(None),
    filename: str | None = Form(None),
    threshold: int = Form(3),
    total_shares: int = Form(5),
    mode: str = Form("stateless"),
    db: Session = Depends(get_db),
):
    """Encrypt a binary file or UTF-8 note using AES-256-GCM and split the DEK into N Shamir shares."""
    if file is not None:
        raw_bytes = await file.read()
        source_name = filename or file.filename or "document.bin"
        mime_type = file.content_type or "application/octet-stream"
    elif text is not None and len(text) > 0:
        raw_bytes = text.encode("utf-8")
        source_name = filename or "secret-note.txt"
        mime_type = "text/plain; charset=utf-8"
    else:
        raise HTTPException(400, "Upload a file or enter text to encrypt")

    if len(raw_bytes) == 0:
        raise HTTPException(400, "Input file cannot be empty")
    if len(raw_bytes) > settings.MAX_UPLOAD_BYTES:
        raise HTTPException(413, f"File size exceeds limit ({settings.MAX_UPLOAD_BYTES // (1024 * 1024)} MB)")

    try:
        res = vault.encrypt_package(
            raw_bytes,
            filename=source_name,
            mime_type=mime_type,
            threshold=threshold,
            total_shares=total_shares,
            mode=mode,
        )
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc

    pkg = res["package"]
    pkg_id = pkg["package_id"]
    records = res["share_records"]

    distribution_receipts: list[dict[str, Any]] = []
    if mode == "distributed":
        deposited_remotes: list[str] = []
        try:
            # Share #2 -> Main Server encrypted vault table
            share2 = records[1]
            row = ClusterVaultShare(
                package_id=pkg_id,
                filename=pkg["filename"],
                share_x=int(share2["x"]),
                threshold=threshold,
                total_shares=total_shares,
                share_server_enc=_wrap_main_share(pkg_id, share2["raw_share"]),
                commitment=share2["commitment"],
                owner_proof_hash=pkg["owner_proof_hash"],
            )
            db.add(row)
            db.flush()

            # Shares #3, #4, #5 -> Legal (:8001), DPO (:8002), Audit (:8003)
            for idx, cid in _CUSTODIAN_MAP:
                rec = records[idx - 1]
                custodian_client.deposit_share(
                    cid=cid,
                    doc_id=pkg_id,
                    user_id=_CLUSTER_USER_ID,
                    share=rec["raw_share"],
                    commitment=rec["commitment"],
                    owner_proof_hash=pkg["owner_proof_hash"],
                    require_approval=False,
                )
                deposited_remotes.append(cid)
            db.commit()
        except Exception as exc:
            db.rollback()
            for cid in deposited_remotes:
                custodian_client.delete_share(cid, pkg_id)
            existing = db.get(ClusterVaultShare, pkg_id)
            if existing:
                db.delete(existing)
                db.commit()
            if isinstance(exc, HTTPException):
                raise
            raise HTTPException(503, f"Distributed cluster deposit failed: {exc}") from exc

        distribution_receipts = [
            {"x": 1, "holder": records[0]["holder_label"], "location": "Owner Download (Local .prvkey)"},
            {"x": 2, "holder": records[1]["holder_label"], "location": "Main Server Vault (:8000)"},
            {"x": 3, "holder": records[2]["holder_label"], "location": "Legal Node (:8001)"},
            {"x": 4, "holder": records[3]["holder_label"], "location": "DPO Node (:8002)"},
            {"x": 5, "holder": records[4]["holder_label"], "location": "Audit Node (:8003)"},
        ]
        # Zero leftover policy: return ONLY Share #1 to the user in distributed mode!
        returned_shares = [
            {
                "x": records[0]["x"],
                "holder_label": records[0]["holder_label"],
                "token": records[0]["token"],
                "commitment": records[0]["commitment"],
                "prvkey_filename": records[0]["prvkey_filename"],
                "prvkey_b64": base64.b64encode(records[0]["prvkey_bytes"]).decode("ascii"),
            }
        ]
        zip_bytes = vault.build_shares_zip(
            package_id=pkg_id,
            package_bytes=res["package_bytes"],
            share_records=[records[0]],
            package_filename=res["package_filename"],
            threshold=threshold,
            total_shares=total_shares,
            include_package=True,
        )
    else:
        distribution_receipts = [
            {"x": r["x"], "holder": r["holder_label"], "location": "Client Download (0 shares stored on server)"}
            for r in records
        ]
        returned_shares = [
            {
                "x": r["x"],
                "holder_label": r["holder_label"],
                "token": r["token"],
                "commitment": r["commitment"],
                "prvkey_filename": r["prvkey_filename"],
                "prvkey_b64": base64.b64encode(r["prvkey_bytes"]).decode("ascii"),
            }
            for r in records
        ]
        zip_bytes = vault.build_shares_zip(
            package_id=pkg_id,
            package_bytes=res["package_bytes"],
            share_records=records,
            package_filename=res["package_filename"],
            threshold=threshold,
            total_shares=total_shares,
            include_package=True,
        )

    audit.record(
        db,
        None,
        "tools.encrypt",
        "package",
        pkg_id,
        {"mode": mode, "threshold": threshold, "total_shares": total_shares, "size": pkg["original_size"]},
    )

    return {
        "package_id": pkg_id,
        "mode": mode,
        "cipher": pkg["cipher"],
        "sss_scheme": pkg["sss_scheme"],
        "threshold": threshold,
        "total_shares": total_shares,
        "filename": pkg["filename"],
        "mime_type": pkg["mime_type"],
        "original_size": pkg["original_size"],
        "plaintext_sha256": pkg["plaintext_sha256"],
        "dek_check": pkg["dek_check"],
        "commitments": pkg["commitments"],
        "package_filename": res["package_filename"],
        "package_b64": base64.b64encode(res["package_bytes"]).decode("ascii"),
        "bundle_zip_filename": f"{Path(pkg['filename']).stem or pkg['filename']}-paket-terkunci.zip",
        "bundle_zip_b64": base64.b64encode(zip_bytes).decode("ascii"),
        "shares": returned_shares,
        "distribution_receipts": distribution_receipts,
    }


@router.post("/inspect")
async def inspect_tool(
    container: UploadFile | None = File(None),
    container_json: str | None = Form(None),
):
    """Read verified metadata headers from a .privora container without decrypting."""
    raw = await _read_container_arg(container, container_json)
    try:
        return vault.inspect_package(raw)
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/verify")
async def verify_tool(
    container: UploadFile | None = File(None),
    container_json: str | None = Form(None),
    share_file: UploadFile | None = File(None),
    share_token: str | None = Form(None),
):
    """Verify PRV2 checksum, container binding, and VSS SHA-256 commitment for one share."""
    raw = await _read_container_arg(container, container_json)
    share_input: bytes | str | None = None
    if share_file is not None:
        share_input = await share_file.read()
    elif share_token and share_token.strip():
        share_input = share_token.strip()
    if not share_input:
        raise HTTPException(400, "Provide a .prvkey file or a PRV2 share token")

    try:
        return vault.verify_package_share(raw, share_input)
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc


@router.post("/decrypt")
async def decrypt_tool(
    container: UploadFile | None = File(None),
    container_json: str | None = Form(None),
    share_files: list[UploadFile] = File(default=[]),
    share_tokens: str | None = Form(None),
    share_tokens_json: str | None = Form(None),
    use_cluster: bool = Form(True),
    output: str = Form("json"),
    db: Session = Depends(get_db),
):
    """Reconstruct the DEK from >=K valid shares and decrypt + authenticate the original file."""
    raw_container = await _read_container_arg(container, container_json)
    try:
        meta = vault.inspect_package(raw_container)
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc

    pkg_id = meta["package_id"]
    threshold = int(meta["threshold"])

    user_inputs: list[bytes | str] = []
    for sf in share_files:
        content = await sf.read()
        if content:
            user_inputs.append(content)

    if share_tokens_json:
        try:
            parsed_list = json.loads(share_tokens_json)
            if isinstance(parsed_list, list):
                user_inputs.extend(str(item).strip() for item in parsed_list if str(item).strip())
        except Exception as exc:
            raise HTTPException(400, f"Invalid share_tokens_json: {exc}") from exc

    if share_tokens:
        for line in share_tokens.replace(",", "\n").splitlines():
            line_clean = line.strip()
            if line_clean:
                user_inputs.append(line_clean)

    if not user_inputs:
        raise HTTPException(400, "Provide .prvkey files or PRV2 share tokens")

    cluster_report: list[dict[str, Any]] = []
    combined_inputs: list[Any] = list(user_inputs)

    # Distributed cluster assistance when user has fewer than K local shares (e.g. Owner Share #1 only)
    if meta["mode"] == "distributed" and use_cluster and len(combined_inputs) < threshold:
        owner_share_decoded = None
        for item in combined_inputs:
            try:
                cand = vault.parse_share_input(item, pkg_id)
                if cand["x"] == 1:
                    owner_share_decoded = cand
                    break
            except vault.VaultError:
                continue

        if owner_share_decoded is None:
            raise HTTPException(
                403,
                "Distributed cluster reconstruction requires Owner Share #1 (.prvkey or PRV2 token) as ownership proof.",
            )

        owner_tok = crypto.owner_proof_token(pkg_id, owner_share_decoded["value"])
        proof_hash_actual = crypto.owner_proof_hash(owner_tok)

        # Pull Share #2 from Main Server Vault (:8000) after verifying owner_proof_hash
        main_row = db.get(ClusterVaultShare, pkg_id)
        if main_row is None:
            cluster_report.append({"custodian": "main (:8000)", "share_x": 2, "status": "not_found"})
        elif not hmac.compare_digest(proof_hash_actual, main_row.owner_proof_hash):
            raise HTTPException(403, "Owner Share #1 proof rejected by Main Server Vault.")
        else:
            try:
                sh2 = _unwrap_main_share(pkg_id, main_row.share_x, main_row.share_server_enc)
                combined_inputs.append(crypto.encode_share(pkg_id, sh2))
                cluster_report.append({"custodian": "main (:8000)", "share_x": 2, "status": "released"})
            except Exception as exc:
                cluster_report.append({"custodian": "main (:8000)", "share_x": 2, "status": f"error: {exc}"})

        # Pull Shares #3..#5 from independent custodian nodes (:8001, :8002, :8003)
        for share_x, cid in _CUSTODIAN_MAP:
            try:
                sh_remote = custodian_client.release_share(
                    cid=cid,
                    doc_id=pkg_id,
                    user_id=_CLUSTER_USER_ID,
                    owner_token=owner_tok,
                )
                combined_inputs.append(crypto.encode_share(pkg_id, sh_remote))
                cluster_report.append({"custodian": cid, "share_x": share_x, "status": "released"})
            except HTTPException as exc:
                if exc.status_code == 403:
                    raise
                cluster_report.append({"custodian": cid, "share_x": share_x, "status": f"offline/unavailable ({exc.detail})"})

    try:
        dec = vault.decrypt_package(raw_container, combined_inputs, verify_commitments=True)
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc

    audit.record(
        db,
        None,
        "tools.decrypt",
        "package",
        pkg_id,
        {"mode": meta["mode"], "used_shares": dec["used_share_indices"], "cluster_steps": len(cluster_report)},
    )

    plaintext: bytes = dec["plaintext"]
    if output == "file":
        return Response(
            content=plaintext,
            media_type=dec["mime_type"],
            headers={"Content-Disposition": f'attachment; filename="{dec["filename"]}"'},
        )

    text_preview: str | None = None
    if dec["mime_type"].startswith("text/") or dec["filename"].lower().endswith((".txt", ".json", ".csv", ".md", ".xml")):
        try:
            text_preview = plaintext[:8192].decode("utf-8")
        except UnicodeDecodeError:
            text_preview = None

    return {
        "package_id": dec["package_id"],
        "mode": dec["mode"],
        "filename": dec["filename"],
        "mime_type": dec["mime_type"],
        "original_size": len(plaintext),
        "threshold": dec["threshold"],
        "total_shares": dec["total_shares"],
        "used_share_indices": dec["used_share_indices"],
        "rejected_shares": dec["rejected_shares"],
        "cluster_report": cluster_report,
        "plaintext_sha256": dec["plaintext_sha256"],
        "data_b64": base64.b64encode(plaintext).decode("ascii"),
        "text_preview": text_preview,
    }


@router.post("/split-secret")
def split_secret_tool(req: SplitSecretRequest, db: Session = Depends(get_db)):
    """Split a secret string/key into N Shamir VSS shares with configurable K."""
    try:
        out = vault.split_secret_text(
            req.secret,
            threshold=req.threshold,
            total_shares=req.total_shares,
            label=req.label,
        )
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc

    audit.record(
        db,
        None,
        "tools.split_secret",
        "secret",
        out["secret_id"],
        {"threshold": req.threshold, "total_shares": req.total_shares, "bytes": out["secret_bytes_len"]},
    )
    return {
        "secret_id": out["secret_id"],
        "label": out["label"],
        "threshold": out["threshold"],
        "total_shares": out["total_shares"],
        "secret_bytes_len": out["secret_bytes_len"],
        "secret_sha256": out["secret_sha256"],
        "dek_check": out["dek_check"],
        "commitments": out["commitments"],
        "shares_zip_filename": f"{Path(out['label']).stem or out['label']}-potongan-kunci.zip",
        "shares_zip_b64": out["shares_zip_b64"],
        "shares": [
            {
                "x": s["x"],
                "holder_label": s["holder_label"],
                "token": s["token"],
                "commitment": s["commitment"],
                "prvkey_filename": s["prvkey_filename"],
                "prvkey_b64": base64.b64encode(s["prvkey_bytes"]).decode("ascii"),
            }
            for s in out["shares"]
        ],
    }


@router.post("/combine-secret")
def combine_secret_tool(req: CombineSecretRequest, db: Session = Depends(get_db)):
    """Reconstruct a secret from K valid PRV2 tokens or .prvkey JSON payloads."""
    try:
        out = vault.combine_secret_shares(
            req.shares,
            threshold=req.threshold,
            secret_id=req.secret_id,
            commitments=req.commitments,
            dek_check=req.dek_check,
        )
    except vault.VaultError as exc:
        raise HTTPException(400, str(exc)) from exc

    audit.record(
        db,
        None,
        "tools.combine_secret",
        "secret",
        out["secret_id"],
        {"threshold": out["threshold"], "used_shares": out["used_share_indices"]},
    )
    return out


@router.get("/evaluate")
def run_crypto_evaluation(quick: bool = Query(default=True)):
    """Execute the live Cryptography & Shamir Secret Sharing robustness/benchmark suite."""
    from tests.eval_robustness import run_evaluation_suite

    return run_evaluation_suite(quick=quick)
