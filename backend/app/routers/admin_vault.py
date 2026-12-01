"""Admin Governance & Audit Console routes for PRIVORA (separate from passwordless user tools)."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hmac
import json

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
import jwt
from pydantic import BaseModel, Field
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, custodian_client
from ..config import settings
from ..database import get_db
from ..models import AuditLog, ClusterVaultShare
from ..ratelimit import RateLimit

router = APIRouter(prefix="/api/admin", tags=["admin"])
_ADMIN_COOKIE = "privora_admin_session"
_login_rl = RateLimit(12, 60)


class AdminLoginRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=256)


def _create_admin_token(email: str) -> str:
    exp = datetime.now(timezone.utc) + timedelta(hours=settings.SESSION_HOURS)
    return jwt.encode({"sub": email, "role": "admin", "exp": exp}, settings.JWT_SECRET, algorithm="HS256")


def require_admin(request: Request) -> str:
    """Validate Admin-only HttpOnly JWT cookie; public user tools never call this dependency."""
    token = request.cookies.get(_ADMIN_COOKIE)
    if not token:
        raise HTTPException(401, "Sesi admin belum masuk. Silakan login terlebih dahulu.")
    try:
        payload = jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise HTTPException(401, "Sesi admin tidak valid atau telah kedaluwarsa.") from exc
    if payload.get("role") != "admin" or not payload.get("sub"):
        raise HTTPException(403, "Akses khusus administrator.")
    return str(payload["sub"])


@router.post("/login", dependencies=[Depends(_login_rl)])
def admin_login(req: AdminLoginRequest, response: Response, db: Session = Depends(get_db)):
    """Authenticate administrator against configured ADMIN_EMAIL and ADMIN_PASSWORD."""
    if not settings.ADMIN_PASSWORD:
        raise HTTPException(503, "Kata sandi admin belum dikonfigurasi pada server.")

    email_ok = hmac.compare_digest(req.email.strip().lower(), settings.ADMIN_EMAIL.lower())
    pw_ok = hmac.compare_digest(req.password, settings.ADMIN_PASSWORD)
    if not (email_ok and pw_ok):
        audit.record(db, None, "admin.login_failed", "admin", req.email.strip().lower()[:60], {"ok": False})
        raise HTTPException(401, "Email atau kata sandi admin salah.")

    token = _create_admin_token(settings.ADMIN_EMAIL)
    response.set_cookie(
        _ADMIN_COOKIE,
        token,
        httponly=True,
        samesite="strict",
        secure=settings.PRODUCTION,
        max_age=settings.SESSION_HOURS * 3600,
        path="/",
    )
    audit.record(db, None, "admin.login", "admin", settings.ADMIN_EMAIL, {"ok": True})
    return {"authenticated": True, "email": settings.ADMIN_EMAIL, "role": "admin"}


@router.post("/logout")
def admin_logout(request: Request, response: Response, db: Session = Depends(get_db)):
    """Clear Admin session cookie."""
    response.delete_cookie(_ADMIN_COOKIE, path="/")
    token = request.cookies.get(_ADMIN_COOKIE)
    if token:
        audit.record(db, None, "admin.logout", "admin", settings.ADMIN_EMAIL, {"ok": True})
    return {"authenticated": False}


@router.get("/me")
def admin_me(email: str = Depends(require_admin)):
    """Check active Admin authentication state."""
    return {"authenticated": True, "email": email, "role": "admin"}


@router.get("/overview")
def admin_overview(_admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    """Return cluster custody status, hash-chain audit integrity, and aggregate crypto metrics."""
    logs = list(db.execute(select(AuditLog)).scalars())
    action_counts: dict[str, int] = {}
    for row in logs:
        action_counts[row.action] = action_counts.get(row.action, 0) + 1

    packages_count = db.query(ClusterVaultShare).count()
    remotes = custodian_client.cluster_status()
    chain = audit.verify_chain(db)

    return {
        "total_operations": len(logs),
        "encrypt_count": action_counts.get("tools.encrypt", 0),
        "decrypt_count": action_counts.get("tools.decrypt", 0),
        "split_count": action_counts.get("tools.split_secret", 0),
        "combine_count": action_counts.get("tools.combine_secret", 0),
        "distributed_packages": packages_count,
        "chain": chain,
        "crypto": {
            "cipher": "AES-256-GCM (AEAD)",
            "sss_scheme": f"Verifiable Shamir Secret Sharing {settings.SECRET_SHARING_THRESHOLD}-of-{settings.SECRET_SHARING_TOTAL} GF(256)",
            "key_separation": len({settings.MASTER_KEY, *settings.CUSTODIAN_KEYS.values()}) == 4,
            "strict_http": settings.CUSTODIAN_STRICT_HTTP,
            "custodians_online": sum(1 for n in remotes if n.get("online")),
            "custodians_total": len(remotes),
        },
        "nodes": [
            {
                "share_index": 1,
                "custodian_id": "owner",
                "name": "Pemilik File / Klien",
                "online": True,
                "endpoint": "client-held",
            },
            {
                "share_index": 2,
                "custodian_id": "main",
                "name": "Server Utama Vault",
                "online": True,
                "endpoint": ":8000",
                "stored_shares": packages_count,
            },
            *[{"share_index": 3 + idx, **n} for idx, n in enumerate(remotes)],
        ],
    }


@router.get("/packages")
def admin_packages(_admin: str = Depends(require_admin), db: Session = Depends(get_db)):
    """List metadata of distributed 3-of-5 cluster vault holdings (never exposes raw shares or plaintext)."""
    rows = list(
        db.execute(select(ClusterVaultShare).order_by(ClusterVaultShare.created_at.desc())).scalars()
    )
    return {
        "items": [
            {
                "package_id": r.package_id,
                "filename": r.filename,
                "share_x": r.share_x,
                "threshold": r.threshold,
                "total_shares": r.total_shares,
                "commitment_prefix": r.commitment[:16],
                "owner_proof_prefix": r.owner_proof_hash[:16],
                "created_at": r.created_at.isoformat() if r.created_at else None,
            }
            for r in rows
        ]
    }


@router.delete("/packages/{package_id}")
def admin_purge_package(
    package_id: str,
    admin_email: str = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Purge a distributed package's Share #2 on Main and Shares #3-#5 across remote custodians."""
    row = db.get(ClusterVaultShare, package_id)
    if not row:
        raise HTTPException(404, "Paket terdistribusi tidak ditemukan pada Server Utama.")
    db.delete(row)
    db.commit()
    for cid in ("legal", "dpo", "audit"):
        custodian_client.delete_share(cid, package_id)
    audit.record(db, None, "admin.purge_package", "package", package_id, {"by": admin_email})
    return {"deleted": True, "package_id": package_id}


@router.get("/audit")
def admin_audit_logs(
    limit: int = Query(default=40, ge=1, le=200),
    _admin: str = Depends(require_admin),
    db: Session = Depends(get_db),
):
    """Return tamper-evident hash-chained audit logs plus chain verification result."""
    chain = audit.verify_chain(db)
    rows = list(db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(limit)).scalars())
    return {
        "chain": chain,
        "items": [
            {
                "id": r.id,
                "ts": r.ts.isoformat() if r.ts else None,
                "actor": r.actor_email,
                "action": r.action,
                "target_type": r.target_type,
                "target_id": r.target_id,
                "detail": json.loads(r.detail or "{}"),
                "hash_prefix": r.hash[:16],
                "prev_hash_prefix": r.prev_hash[:16],
            }
            for r in rows
        ],
    }


@router.get("/evaluate")
def admin_evaluate(_admin: str = Depends(require_admin)):
    """Run full non-quick Cryptography & Shamir Secret Sharing benchmark suite from Admin console."""
    from tests.eval_robustness import run_evaluation_suite

    return run_evaluation_suite(quick=False)
