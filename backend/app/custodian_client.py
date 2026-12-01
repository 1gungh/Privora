"""Klien orkestrasi 3 Server Kustodian Independen (Legal, DPO, Audit Independen).
Masing-masing server menyimpan 1 share (total 5 share = 1 Pemilik + 1 Main + 3 Server Kustodian).
"""
from __future__ import annotations

import json
import time

import httpx
from fastapi import HTTPException

from . import crypto
from .config import settings
from .custodian_node import CUSTODIAN_LABELS, CustodianVaultService

CUSTODIAN_ORDER = ("legal", "dpo", "audit")
_LOCAL_SERVICES: dict[str, CustodianVaultService] = {}
_LOCAL_VAULT_TAG: str | None = None


def _get_local_service(cid: str) -> CustodianVaultService:
    global _LOCAL_VAULT_TAG
    current_tag = str(settings.VAULT_DIR)
    if _LOCAL_VAULT_TAG != current_tag:
        _LOCAL_SERVICES.clear()
        _LOCAL_VAULT_TAG = current_tag
    if cid not in _LOCAL_SERVICES:
        _LOCAL_SERVICES[cid] = CustodianVaultService(cid)
    return _LOCAL_SERVICES[cid]


def _signed_headers(method: str, path: str, body: bytes) -> dict[str, str]:
    ts = str(int(time.time()))
    sig = crypto.sign_interservice(method, path, body, ts)
    return {"X-Privora-Ts": ts, "X-Privora-Sig": sig, "Content-Type": "application/json"}


def _request(cid: str, method: str, path: str, payload: dict | None = None) -> dict:
    body = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8") if payload is not None else b""
    headers = _signed_headers(method, path, body)
    url = settings.CUSTODIAN_URLS.get(cid, "")

    if url:
        try:
            with httpx.Client(base_url=url, timeout=5.0) as cli:
                res = cli.request(method, path, content=body if payload is not None else None, headers=headers)
        except httpx.RequestError as exc:
            raise HTTPException(503, f"Server kustodian {CUSTODIAN_LABELS[cid]} (http) tidak dapat dihubungi.") from exc
        if res.status_code >= 400:
            try:
                detail = res.json().get("detail", res.text)
            except Exception:
                detail = res.text
            raise HTTPException(res.status_code, detail)
        return res.json()

    if settings.CUSTODIAN_STRICT_HTTP:
        raise HTTPException(503, f"Server kustodian {CUSTODIAN_LABELS[cid]} tidak dikonfigurasi/offline.")

    svc = _get_local_service(cid)
    svc.verify_hmac(method, path, body, headers["X-Privora-Ts"], headers["X-Privora-Sig"])
    if method == "GET" and path == "/api/custodian/pubkey":
        return svc.get_pubkey()
    if method == "GET" and path == "/api/custodian/stats":
        return svc.stats()
    if method == "POST" and path == "/api/custodian/shares":
        return svc.store_share(payload or {})
    if method == "POST" and path.endswith("/approve"):
        doc_id = path.split("/")[-2]
        return svc.approve_share(doc_id, payload or {})
    if method == "POST" and path.endswith("/release"):
        doc_id = path.split("/")[-2]
        return svc.release_share(doc_id, payload or {})
    if method == "DELETE" and path.startswith("/api/custodian/shares/"):
        doc_id = path.rsplit("/", 1)[-1]
        return svc.delete_share(doc_id)
    raise HTTPException(404, "Endpoint kustodian tidak ditemukan.")


def deposit_share(
    cid: str,
    doc_id: str,
    user_id: str,
    share: dict,
    commitment: str,
    owner_proof_hash: str = "",
    require_approval: bool = False,
) -> dict:
    pub_info = _request(cid, "GET", "/api/custodian/pubkey")
    aad = f"custodian-deposit-v2:{cid}:{doc_id}:{user_id}:{share['x']}".encode("utf-8")
    sealed_blob = crypto.seal_for_pubkey(pub_info["pubkey"], share["value"], aad)
    return _request(
        cid,
        "POST",
        "/api/custodian/shares",
        {
            "doc_id": doc_id,
            "user_id": user_id,
            "share_x": share["x"],
            "sealed_blob": sealed_blob,
            "commitment": commitment,
            "owner_proof_hash": owner_proof_hash,
            "require_approval": require_approval,
        },
    )


def approve_share(cid: str, doc_id: str, recovery_request_id: str, hours: int = 24) -> dict:
    return _request(
        cid,
        "POST",
        f"/api/custodian/shares/{doc_id}/approve",
        {"recovery_request_id": recovery_request_id, "hours": hours},
    )


def release_share(
    cid: str,
    doc_id: str,
    user_id: str,
    recovery_request_id: str | None = None,
    owner_token: str = "",
) -> dict:
    res = _request(
        cid,
        "POST",
        f"/api/custodian/shares/{doc_id}/release",
        {"user_id": user_id, "recovery_request_id": recovery_request_id or "", "owner_token": owner_token},
    )
    return {"x": int(res["x"]), "value": crypto.b64d(res["value_b64"])}


def delete_share(cid: str, doc_id: str) -> None:
    try:
        _request(cid, "DELETE", f"/api/custodian/shares/{doc_id}")
    except HTTPException:
        pass


def cluster_status() -> list[dict]:
    nodes: list[dict] = []
    for cid in CUSTODIAN_ORDER:
        url = settings.CUSTODIAN_URLS.get(cid, "")
        transport_mode = "http" if url else "isolated-node"
        try:
            st = _request(cid, "GET", "/api/custodian/stats")
            nodes.append({**st, "online": True, "transport": transport_mode, "endpoint": url or f"isolated:{cid}"})
        except HTTPException as exc:
            nodes.append({
                "custodian_id": cid,
                "name": CUSTODIAN_LABELS[cid],
                "online": False,
                "transport": transport_mode,
                "endpoint": url or f"isolated:{cid}",
                "error": exc.detail,
            })
    return nodes
