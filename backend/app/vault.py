"""Binary-safe AES-256-GCM + Verifiable Shamir Secret Sharing (.privora / .prvkey) engine.

Pure cryptography container layer with zero authentication or PII coupling:
- Supports arbitrary binary files and UTF-8 text notes.
- Binds all container header fields and VSS commitments into AES-256-GCM AAD.
- Splits the ephemeral 256-bit DEK into N Shamir shares with threshold K (default 3-of-5).
- Produces both individual `.prvkey` files/tokens and optional ZIP bundles so every
  share can be distributed to an independent holder or custodian node (zero leftover shares).
"""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import uuid
import zipfile

from cryptography.exceptions import InvalidTag

from app.crypto import (
    combine_shares,
    combine_shares_verifiable,
    decode_share,
    decrypt,
    encode_share,
    encrypt,
    new_key,
    owner_proof_hash,
    owner_proof_token,
    split_secret_verifiable,
    verify_share_commitment,
    zeroize,
)

CONTAINER_FORMAT = "PRIVORA-CRYPTO-V1"
SHARE_FILE_FORMAT = "PRIVORA-KEY-SHARE-V1"
CONTAINER_VERSION = 1
_SECRET_MAGIC = b"PSv1"

_DISTRIBUTED_HOLDER_LABELS = {
    1: "Share #1 — Owner (Personal Recovery Key)",
    2: "Share #2 — Main Server Node (:8000)",
    3: "Share #3 — Legal Custodian Node (:8001)",
    4: "Share #4 — DPO Custodian Node (:8002)",
    5: "Share #5 — Audit Custodian Node (:8003)",
}


class VaultError(Exception):
    """Raised when container parsing, share validation, or decryption fails."""


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def sanitize_filename(filename: str | None, fallback: str = "secret.bin") -> str:
    """Strip path traversal components and control characters while keeping extension."""
    raw = (filename or "").strip().replace("\\", "/").split("/")[-1]
    cleaned = re.sub(r"[\x00-\x1f<>:\"/\\|?*]+", "_", raw).strip(". ")
    return cleaned[:160] if cleaned else fallback


def validate_params(threshold: int, total_shares: int, mode: str = "stateless") -> None:
    """Validate Shamir threshold (K) and total shares (N) constraints."""
    if mode not in ("stateless", "distributed"):
        raise VaultError("mode must be 'stateless' or 'distributed'")
    if not isinstance(threshold, int) or not isinstance(total_shares, int):
        raise VaultError("threshold and total_shares must be integers")
    if total_shares < 2 or total_shares > 10:
        raise VaultError("total_shares (N) must be between 2 and 10")
    if threshold < 2 or threshold > total_shares:
        raise VaultError("threshold (K) must satisfy 2 <= K <= N")
    if mode == "distributed" and total_shares != 5:
        raise VaultError("distributed cluster mode requires total_shares (N) = 5 across the 5 independent holders")


def _canonical_aad_bytes(header: dict) -> bytes:
    """Build deterministic AAD bytes binding container metadata and VSS commitments."""
    aad_obj = {
        "format": header["format"],
        "version": header["version"],
        "package_id": header["package_id"],
        "mode": header["mode"],
        "threshold": int(header["threshold"]),
        "total_shares": int(header["total_shares"]),
        "filename": header["filename"],
        "mime_type": header["mime_type"],
        "original_size": int(header["original_size"]),
        "plaintext_sha256": header["plaintext_sha256"],
        "dek_check": header["dek_check"],
        "commitments": {str(k): str(v) for k, v in sorted(header["commitments"].items(), key=lambda kv: int(kv[0]))},
    }
    return json.dumps(aad_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _parse_package(package_data: bytes | str | dict) -> dict:
    """Parse and validate structural integrity of an encrypted PRIVORA container."""
    if isinstance(package_data, dict):
        pkg = package_data
    else:
        if isinstance(package_data, (bytes, bytearray)) and bytes(package_data[:2]) == b"PK":
            raise VaultError("UPLOADED_ZIP_BUNDLE")
        try:
            text = package_data.decode("utf-8") if isinstance(package_data, (bytes, bytearray)) else str(package_data)
            pkg = json.loads(text)
        except Exception as exc:
            raise VaultError(f"Invalid .privora container JSON: {exc}") from exc

    if isinstance(pkg, dict) and pkg.get("format") == SHARE_FILE_FORMAT:
        raise VaultError("UPLOADED_SHARE_INSTEAD_OF_PACKAGE")

    if not isinstance(pkg, dict) or pkg.get("format") != CONTAINER_FORMAT:
        raise VaultError("Unsupported container format (expected PRIVORA-CRYPTO-V1 container)")

    required = {
        "version",
        "package_id",
        "mode",
        "threshold",
        "total_shares",
        "filename",
        "mime_type",
        "original_size",
        "plaintext_sha256",
        "dek_check",
        "commitments",
        "nonce",
        "ct",
    }
    missing = [k for k in required if k not in pkg]
    if missing:
        raise VaultError(f"Corrupted .privora container: missing fields {', '.join(missing)}")
    return pkg


def encrypt_package(
    data: bytes,
    filename: str = "secret.bin",
    mime_type: str = "application/octet-stream",
    threshold: int = 3,
    total_shares: int = 5,
    mode: str = "stateless",
) -> dict:
    """Encrypt arbitrary bytes with AES-256-GCM and split the DEK into N Verifiable Shamir shares."""
    if not isinstance(data, (bytes, bytearray)):
        raise VaultError("data must be bytes")
    validate_params(threshold, total_shares, mode=mode)

    safe_name = sanitize_filename(filename, fallback="secret.bin")
    safe_mime = (mime_type or "application/octet-stream").strip()[:120] or "application/octet-stream"
    package_id = str(uuid.uuid4())
    created_at = _now_iso()
    plaintext = bytes(data)
    pt_hash = hashlib.sha256(plaintext).hexdigest()

    dek_buf = bytearray(new_key())
    try:
        vss = split_secret_verifiable(
            bytes(dek_buf),
            doc_id=package_id,
            total=total_shares,
            threshold=threshold,
        )
        proof_tok: str | None = None
        proof_hash_val: str | None = None
        if mode == "distributed":
            proof_tok = owner_proof_token(package_id, vss["shares"][0]["value"])
            proof_hash_val = owner_proof_hash(proof_tok)

        package_dict = {
            "format": CONTAINER_FORMAT,
            "version": CONTAINER_VERSION,
            "package_id": package_id,
            "created_at": created_at,
            "mode": mode,
            "cipher": "AES-256-GCM",
            "sss_scheme": "Shamir-GF256-0x11B-VSS",
            "threshold": threshold,
            "total_shares": total_shares,
            "filename": safe_name,
            "mime_type": safe_mime,
            "original_size": len(plaintext),
            "plaintext_sha256": pt_hash,
            "dek_check": vss["dek_check"],
            "commitments": vss["commitments"],
            "owner_proof_hash": proof_hash_val,
            "alg": "AES-256-GCM",
            "nonce": "",
            "ct": "",
        }
        aad = _canonical_aad_bytes(package_dict)
        blob = encrypt(bytes(dek_buf), plaintext, aad)
        package_dict["alg"] = blob["alg"]
        package_dict["nonce"] = blob["nonce"]
        package_dict["ct"] = blob["ct"]

        package_bytes = json.dumps(package_dict, indent=2).encode("utf-8")
        share_records = []
        stem = Path(safe_name).stem or "secret"
        for sh in vss["shares"]:
            x = int(sh["x"])
            tok = encode_share(package_id, sh)
            holder = (
                _DISTRIBUTED_HOLDER_LABELS.get(x, f"Custodian #{x}")
                if mode == "distributed"
                else f"Holder #{x} of {total_shares}"
            )
            key_doc = {
                "format": SHARE_FILE_FORMAT,
                "package_id": package_id,
                "filename": safe_name,
                "share_index": x,
                "threshold": threshold,
                "total_shares": total_shares,
                "holder_label": holder,
                "commitment": vss["commitments"][str(x)],
                "share_token": tok,
                "created_at": created_at,
            }
            key_bytes = json.dumps(key_doc, indent=2).encode("utf-8")
            share_records.append(
                {
                    "x": x,
                    "holder_label": holder,
                    "token": tok,
                    "commitment": vss["commitments"][str(x)],
                    "raw_share": sh,
                    "prvkey_filename": f"{stem}-kunci-{x}-dari-{total_shares}.json",
                    "prvkey_bytes": key_bytes,
                }
            )
        return {
            "package": package_dict,
            "package_bytes": package_bytes,
            "package_filename": f"{stem}-terkunci.json",
            "share_records": share_records,
            "owner_proof_token": proof_tok,
        }
    finally:
        zeroize(dek_buf)


def parse_share_input(share_input: str | bytes | dict, package_id: str) -> dict:
    """Parse either a PRV2 token string or a JSON .prvkey file into a raw share dict."""
    token: str | None = None
    expected_index: int | None = None

    if isinstance(share_input, dict):
        obj = share_input
        if obj.get("format") == CONTAINER_FORMAT:
            raise VaultError("UPLOADED_PACKAGE_INSTEAD_OF_SHARE")
        if obj.get("package_id") and obj["package_id"] != package_id:
            raise VaultError(
                f"Share file belongs to package {obj['package_id']}, expected {package_id}"
            )
        token = str(obj.get("share_token") or "").strip()
        if "share_index" in obj:
            expected_index = int(obj["share_index"])
    else:
        raw_text = (
            share_input.decode("utf-8", errors="strict")
            if isinstance(share_input, (bytes, bytearray))
            else str(share_input)
        ).strip()
        if not raw_text:
            raise VaultError("Empty share input")
        if raw_text.startswith("{"):
            try:
                obj = json.loads(raw_text)
            except Exception as exc:
                raise VaultError(f"Invalid .prvkey JSON: {exc}") from exc
            return parse_share_input(obj, package_id)
        token = raw_text

    if not token:
        raise VaultError("Missing PRV2 share token")

    try:
        decoded = decode_share(token, package_id)
    except ValueError as exc:
        raise VaultError(str(exc)) from exc

    if expected_index is not None and decoded["x"] != expected_index:
        raise VaultError(f"Share index mismatch: header says {expected_index}, token encodes {decoded['x']}")
    return decoded


def inspect_package(package_data: bytes | str | dict) -> dict:
    """Return safe public metadata from a .privora container without decrypting."""
    pkg = _parse_package(package_data)
    return {
        "format": pkg["format"],
        "version": pkg["version"],
        "package_id": pkg["package_id"],
        "created_at": pkg.get("created_at"),
        "mode": pkg["mode"],
        "cipher": pkg.get("cipher", "AES-256-GCM"),
        "sss_scheme": pkg.get("sss_scheme", "Shamir-GF256-0x11B-VSS"),
        "threshold": int(pkg["threshold"]),
        "total_shares": int(pkg["total_shares"]),
        "filename": pkg["filename"],
        "mime_type": pkg["mime_type"],
        "original_size": int(pkg["original_size"]),
        "plaintext_sha256": pkg["plaintext_sha256"],
        "dek_check": pkg["dek_check"],
        "commitments": pkg["commitments"],
    }


def verify_package_share(package_data: bytes | str | dict, share_input: str | bytes | dict) -> dict:
    """Verify PRV2 syntax, checksum, package binding, and VSS commitment for a single share."""
    pkg = _parse_package(package_data)
    package_id = pkg["package_id"]
    commitments = pkg.get("commitments") or {}
    parsed = parse_share_input(share_input, package_id)
    x = int(parsed["x"])
    valid_commitment = verify_share_commitment(package_id, parsed, commitments)
    return {
        "package_id": package_id,
        "filename": pkg["filename"],
        "share_index": x,
        "threshold": int(pkg["threshold"]),
        "total_shares": int(pkg["total_shares"]),
        "checksum_valid": True,
        "commitment_valid": valid_commitment,
        "commitment_expected": commitments.get(str(x)),
        "valid": valid_commitment,
    }


def decrypt_package(
    package_data: bytes | str | dict,
    share_inputs: list[str | bytes | dict],
    verify_commitments: bool = True,
) -> dict:
    """Verify shares, reconstruct the DEK via Shamir VSS, and decrypt + authenticate the file."""
    pkg = _parse_package(package_data)
    package_id = pkg["package_id"]
    threshold = int(pkg["threshold"])
    total_shares = int(pkg["total_shares"])
    commitments = pkg.get("commitments") or {}
    dek_check = pkg.get("dek_check")

    decoded_shares: list[dict] = []
    seen_x: set[int] = set()
    rejected: list[dict] = []

    for idx, item in enumerate(share_inputs, start=1):
        try:
            sh = parse_share_input(item, package_id)
            x = int(sh["x"])
            if x < 1 or x > total_shares:
                raise VaultError(f"Share index #{x} out of range 1..{total_shares}")
            if x in seen_x:
                raise VaultError(f"Duplicate share index #{x}")
            seen_x.add(x)
            if verify_commitments and not verify_share_commitment(package_id, sh, commitments):
                rejected.append({"input_position": idx, "x": x, "reason": "VSS commitment mismatch"})
                continue
            decoded_shares.append(sh)
        except VaultError as exc:
            rejected.append({"input_position": idx, "x": None, "reason": str(exc)})

    if len(decoded_shares) < threshold:
        detail = "; ".join(f"#{r['input_position']}: {r['reason']}" for r in rejected) or "insufficient shares"
        raise VaultError(
            f"Need at least {threshold} valid distinct shares (got {len(decoded_shares)} valid of {len(share_inputs)}). Details: {detail}"
        )

    aad = _canonical_aad_bytes(pkg)
    blob = {"alg": pkg.get("alg", "AES-256-GCM"), "nonce": pkg["nonce"], "ct": pkg["ct"]}

    dek_buf: bytearray | None = None
    try:
        try:
            dek_bytes, vss_rejected = combine_shares_verifiable(
                decoded_shares,
                threshold=threshold,
                doc_id=package_id,
                commitments=commitments if verify_commitments else None,
                dek_check=dek_check,
            )
        except ValueError as exc:
            raise VaultError(f"Secret reconstruction failed: {exc}") from exc

        rejected_set = set(vss_rejected)
        used_indices = [int(s["x"]) for s in decoded_shares if int(s["x"]) not in rejected_set][:threshold]
        for bad_x in vss_rejected:
            rejected.append({"input_position": None, "x": int(bad_x), "reason": "VSS commitment mismatch"})

        dek_buf = bytearray(dek_bytes)
        try:
            plaintext = decrypt(bytes(dek_buf), blob, aad)
        except (ValueError, InvalidTag) as exc:
            raise VaultError(f"AES-256-GCM authentication failed (container tampered or wrong shares): {exc}") from exc

        actual_sha = hashlib.sha256(plaintext).hexdigest()
        if actual_sha != pkg["plaintext_sha256"]:
            raise VaultError("Decrypted payload SHA-256 mismatch")

        return {
            "plaintext": plaintext,
            "filename": pkg["filename"],
            "mime_type": pkg["mime_type"],
            "package_id": package_id,
            "mode": pkg["mode"],
            "threshold": threshold,
            "total_shares": total_shares,
            "used_share_indices": used_indices,
            "rejected_shares": rejected,
            "plaintext_sha256": actual_sha,
        }
    finally:
        zeroize(dek_buf)


def build_shares_zip(
    package_id: str,
    package_bytes: bytes | None,
    share_records: list[dict],
    package_filename: str = "document.privora",
    threshold: int = 3,
    total_shares: int = 5,
    include_package: bool = True,
) -> bytes:
    """Bundle .prvkey share files (and optionally .privora container) into an in-memory ZIP."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
        if include_package and package_bytes is not None:
            zf.writestr(package_filename, package_bytes)
        for rec in share_records:
            zf.writestr(rec["prvkey_filename"], rec["prvkey_bytes"])
        guide = (
            f"PRIVORA — Paket File Terkunci & Potongan Kunci ({threshold} dari {total_shares} orang)\n"
            f"File Terkunci : {package_filename}\n"
            f"Cara Pakai    :\n"
            f"1. Berikan 1 file potongan kunci (*-kunci-*.json) ke masing-masing {total_shares} orang yang dipercaya.\n"
            f"2. Untuk membuka kembali file, cukup kumpulkan minimal {threshold} potongan kunci dari {threshold} orang.\n"
            f"3. Buka menu 'Buka File' di PRIVORA, masukkan {package_filename} dan {threshold} potongan kunci tersebut.\n"
        )
        zf.writestr("CARA_PAKAI.txt", guide.encode("utf-8"))
    return buf.getvalue()


def split_secret_text(
    secret_text: str,
    threshold: int = 3,
    total_shares: int = 5,
    label: str = "secret",
) -> dict:
    """Split an arbitrary UTF-8 secret into N Verifiable Shamir shares with threshold K."""
    if not isinstance(secret_text, str) or not secret_text:
        raise VaultError("Secret must be a non-empty string")
    validate_params(threshold, total_shares, mode="stateless")

    secret_id = str(uuid.uuid4())
    safe_label = sanitize_filename(label, fallback="secret")
    created_at = _now_iso()
    plain_bytes = secret_text.encode("utf-8")
    pt_hash = hashlib.sha256(plain_bytes).hexdigest()
    # Frame = MAGIC + SHA-256[:8] + secret, so reconstruction with too few / wrong shares is detected.
    raw_buf = bytearray(_SECRET_MAGIC + hashlib.sha256(plain_bytes).digest()[:8] + plain_bytes)
    try:
        vss = split_secret_verifiable(bytes(raw_buf), doc_id=secret_id, total=total_shares, threshold=threshold)
        shares_out = []
        stem = Path(safe_label).stem or "secret"
        for sh in vss["shares"]:
            x = int(sh["x"])
            tok = encode_share(secret_id, sh)
            key_doc = {
                "format": SHARE_FILE_FORMAT,
                "package_id": secret_id,
                "filename": safe_label,
                "share_index": x,
                "threshold": threshold,
                "total_shares": total_shares,
                "holder_label": f"Holder #{x} of {total_shares}",
                "commitment": vss["commitments"][str(x)],
                "dek_check": vss["dek_check"],
                "share_token": tok,
                "created_at": created_at,
            }
            key_bytes = json.dumps(key_doc, indent=2).encode("utf-8")
            shares_out.append(
                {
                    "x": x,
                    "holder_label": key_doc["holder_label"],
                    "token": tok,
                    "commitment": key_doc["commitment"],
                    "prvkey_filename": f"{stem}-kunci-{x}-dari-{total_shares}.json",
                    "prvkey_bytes": key_bytes,
                    "prvkey_json": key_doc,
                }
            )
        zip_bytes = build_shares_zip(
            package_id=secret_id,
            package_bytes=None,
            share_records=shares_out,
            package_filename=f"{stem}-potongan-kunci.json",
            threshold=threshold,
            total_shares=total_shares,
            include_package=False,
        )
        return {
            "secret_id": secret_id,
            "label": safe_label,
            "threshold": threshold,
            "total_shares": total_shares,
            "secret_bytes_len": len(plain_bytes),
            "secret_sha256": pt_hash,
            "dek_check": vss["dek_check"],
            "commitments": vss["commitments"],
            "shares": shares_out,
            "shares_zip_b64": base64.b64encode(zip_bytes).decode("ascii"),
        }
    finally:
        zeroize(raw_buf)


def combine_secret_shares(
    share_inputs: list[str | bytes | dict],
    threshold: int | None = None,
    secret_id: str | None = None,
    commitments: dict[str, str] | None = None,
    dek_check: str | None = None,
) -> dict:
    """Reconstruct a secret from K valid PRV2 or .prvkey shares."""
    if not share_inputs:
        raise VaultError("Provide at least 2 shares to reconstruct a secret")

    inferred_id = (secret_id or "").strip() or None
    inferred_threshold = threshold
    inferred_dek_check = dek_check
    normalized_items: list[dict | str] = []

    for item in share_inputs:
        if isinstance(item, (bytes, bytearray)):
            text = item.decode("utf-8", errors="strict").strip()
        elif isinstance(item, dict):
            text = None
            obj = item
        else:
            text = str(item).strip()
            obj = None

        if obj is None and text and text.startswith("{"):
            try:
                obj = json.loads(text)
            except Exception as exc:
                raise VaultError(f"Invalid .prvkey JSON: {exc}") from exc

        if obj is not None:
            if not inferred_id and obj.get("package_id"):
                inferred_id = str(obj["package_id"])
            if inferred_threshold is None and obj.get("threshold") is not None:
                inferred_threshold = int(obj["threshold"])
            if not inferred_dek_check and obj.get("dek_check"):
                inferred_dek_check = str(obj["dek_check"])
            normalized_items.append(obj)
        elif text:
            parts = text.split(".")
            if len(parts) >= 2 and parts[0] in ("PRV2", "PRV1") and not inferred_id:
                inferred_id = parts[1]
            normalized_items.append(text)

    if not inferred_id:
        raise VaultError("Could not determine secret ID/prefix from the supplied shares")
    if inferred_threshold is None:
        inferred_threshold = len(normalized_items)
    if inferred_threshold < 2 or inferred_threshold > 10:
        raise VaultError("threshold (K) must be between 2 and 10")

    decoded_shares: list[dict] = []
    seen_x: set[int] = set()
    rejected: list[dict] = []

    for idx, item in enumerate(normalized_items, start=1):
        try:
            sh = parse_share_input(item, inferred_id)
            x = int(sh["x"])
            if x in seen_x:
                raise VaultError(f"Duplicate share index #{x}")
            seen_x.add(x)
            if commitments and not verify_share_commitment(inferred_id, sh, commitments):
                rejected.append({"input_position": idx, "x": x, "reason": "VSS commitment mismatch"})
                continue
            decoded_shares.append(sh)
        except VaultError as exc:
            rejected.append({"input_position": idx, "x": None, "reason": str(exc)})

    if len(decoded_shares) < inferred_threshold:
        detail = "; ".join(f"#{r['input_position']}: {r['reason']}" for r in rejected) or "insufficient shares"
        raise VaultError(
            f"Need at least {inferred_threshold} valid shares (got {len(decoded_shares)} valid). {detail}"
        )

    out_buf: bytearray | None = None
    try:
        use_vss = bool(inferred_id and len(inferred_id) > 8 and (commitments or inferred_dek_check))
        try:
            if use_vss:
                raw_secret, vss_rejected = combine_shares_verifiable(
                    decoded_shares,
                    threshold=inferred_threshold,
                    doc_id=inferred_id,
                    commitments=commitments,
                    dek_check=inferred_dek_check,
                )
            else:
                vss_rejected = []
                raw_secret = combine_shares(decoded_shares[:inferred_threshold], threshold=inferred_threshold)
        except ValueError as exc:
            raise VaultError(f"Secret reconstruction failed: {exc}") from exc

        for bad_x in vss_rejected:
            rejected.append({"input_position": None, "x": int(bad_x), "reason": "VSS commitment mismatch"})
        rejected_set = set(vss_rejected)
        used_indices = [int(s["x"]) for s in decoded_shares if int(s["x"]) not in rejected_set][:inferred_threshold]

        framed = bytes(raw_secret)
        if (
            len(framed) < len(_SECRET_MAGIC) + 8
            or not framed.startswith(_SECRET_MAGIC)
            or hashlib.sha256(framed[len(_SECRET_MAGIC) + 8:]).digest()[:8] != framed[len(_SECRET_MAGIC):len(_SECRET_MAGIC) + 8]
        ):
            raise VaultError(
                "Not enough valid shares: reconstruction produced an invalid secret (too few or mismatched shares)"
            )
        out_buf = bytearray(framed[len(_SECRET_MAGIC) + 8:])
        try:
            decoded_text = bytes(out_buf).decode("utf-8")
            utf8_valid = True
        except UnicodeDecodeError:
            decoded_text = base64.b64encode(bytes(out_buf)).decode("ascii")
            utf8_valid = False

        return {
            "secret_id": inferred_id,
            "threshold": inferred_threshold,
            "secret": decoded_text,
            "utf8_valid": utf8_valid,
            "secret_b64": base64.b64encode(bytes(out_buf)).decode("ascii"),
            "secret_bytes_len": len(out_buf),
            "secret_sha256": hashlib.sha256(bytes(out_buf)).hexdigest(),
            "vss_verified": use_vss,
            "used_share_indices": used_indices,
            "rejected_shares": rejected,
        }
    finally:
        zeroize(out_buf)
