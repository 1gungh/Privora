import json
import re
from collections import Counter
from datetime import timedelta

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .. import audit, crypto, custodian_client
from ..config import settings
from ..database import get_db
from ..detection import ENTITY_LABEL, RISK_ORDER
from ..models import AuditLog, CustomRule, Document, RecoveryRequest, SystemVault, User, now
from ..schemas import DecideIn, RuleIn, UserPatch
from ..security import admin_user
from .recovery import view as recovery_view

router = APIRouter(prefix="/api/admin", tags=["admin"])

_NESTED_QUANT = re.compile(r"\((?:[^()]*[+*][^()]*)\)[+*{]")


def _check_rule(r: RuleIn) -> None:
    if r.risk not in RISK_ORDER:
        raise HTTPException(422, "Risk harus CRITICAL/HIGH/MEDIUM/LOW.")
    try:
        re.compile(r.pattern)
    except re.error as exc:
        raise HTTPException(422, f"Regex tidak valid: {exc}")
    if _NESTED_QUANT.search(r.pattern):
        raise HTTPException(422, "Pola ditolak: kuantor bersarang berisiko membuat pemindaian macet (ReDoS).")


def _admin_escrow_privkey(request: Request, admin: User) -> bytes | None:
    tok = request.cookies.get(settings.ESCROW_COOKIE_NAME)
    if not tok:
        return None
    try:
        return crypto.open_session_secret(tok, admin.id)
    except Exception:
        return None


@router.get("/overview")
def overview(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    users = list(db.execute(select(User)).scalars())
    docs = list(db.execute(select(Document)).scalars())
    by_type: Counter = Counter()
    by_risk: Counter = Counter()
    per_day: Counter = Counter()
    for d in docs:
        per_day[d.created_at.date().isoformat()] += 1
        for f in json.loads(d.detections_json):
            by_type[f["entity_type"]] += 1
            by_risk[f["risk"]] += 1
    today = now().date()
    days = [(today - timedelta(days=i)).isoformat() for i in range(13, -1, -1)]
    pending = db.scalar(select(func.count()).select_from(RecoveryRequest).where(RecoveryRequest.status == "pending"))
    vault = db.get(SystemVault, "escrow")
    nodes = custodian_client.cluster_status()
    return {
        "users": len(users), "active_users": sum(u.is_active for u in users), "admins": sum(u.role == "admin" for u in users),
        "documents": len(docs), "protected": sum(d.status == "protected" for d in docs),
        "findings": sum(by_type.values()), "pending_recovery": pending,
        "by_type": [{"type": t, "label": ENTITY_LABEL.get(t, t), "count": c} for t, c in by_type.most_common(10)],
        "by_risk": dict(by_risk), "per_day": [{"day": d, "count": per_day.get(d, 0)} for d in days],
        "chain": audit.verify_chain(db),
        "crypto": {
            "scheme": "AES-256-GCM + Shamir 3-of-5 VSS (GF(256))",
            "threshold": 3,
            "total": 5,
            "kdf": "HKDF-SHA256",
            "key_separation": len({settings.MASTER_KEY, *settings.CUSTODIAN_KEYS.values()}) == 4,
            "escrow_x25519": bool(vault),
            "custodians_online": sum(1 for n in nodes if n["online"]),
            "custodians_total": len(nodes),
        },
        "cluster": nodes,
    }


@router.get("/evaluation")
def run_evaluation(admin: User = Depends(admin_user)):
    """Jalankan evaluasi deteksi, metrik privasi, dan uji robustness kriptografi 5-of-5 langsung dari UI admin."""
    from tests.eval_detection import evaluate as eval_det
    from tests.eval_robustness import run_all as eval_rob

    det = eval_det(verbose=False)
    rob = eval_rob(verbose=False)
    return {"detection": det, "robustness": rob}


@router.get("/users")
def users(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    counts = dict(db.execute(select(Document.user_id, func.count()).group_by(Document.user_id)).all())
    return [{"id": u.id, "name": u.name, "email": u.email, "role": u.role, "is_active": u.is_active,
             "documents": counts.get(u.id, 0), "created_at": u.created_at.isoformat(),
             "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None}
            for u in db.execute(select(User).order_by(User.created_at)).scalars()]


@router.patch("/users/{user_id}")
def patch_user(user_id: str, body: UserPatch, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    u = db.get(User, user_id)
    if not u:
        raise HTTPException(404, "Pengguna tidak ditemukan.")
    if u.id == admin.id:
        raise HTTPException(400, "Tidak dapat mengubah akun Anda sendiri.")
    changes = {}
    if body.is_active is not None:
        u.is_active = body.is_active
        changes["is_active"] = body.is_active
    if body.role is not None:
        if body.role not in ("user", "admin"):
            raise HTTPException(422, "Role tidak valid.")
        if body.role == "admin" and u.role != "admin":
            escrow_priv = _admin_escrow_privkey(request, admin)
            if escrow_priv and u.user_pubkey:
                buf = bytearray(escrow_priv)
                try:
                    u.admin_escrow_pending = json.dumps(
                        crypto.seal_for_pubkey(u.user_pubkey, escrow_priv, f"promote:{u.id}".encode("utf-8"))
                    )
                finally:
                    crypto.zeroize(buf)
        elif body.role == "user":
            u.admin_escrow_key_enc = None
            u.admin_escrow_pending = None
        u.role = body.role
        changes["role"] = body.role
    db.commit()
    audit.record(db, admin, "admin.user_update", "user", u.id, changes)
    return {"ok": True}


@router.get("/recovery")
def recovery_queue(status: str | None = None, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    q = select(RecoveryRequest).order_by(RecoveryRequest.created_at.desc())
    if status:
        q = q.where(RecoveryRequest.status == status)
    return [recovery_view(r, True) for r in db.execute(q).scalars()]


@router.post("/recovery/{req_id}/decide")
def decide(req_id: str, body: DecideIn, request: Request, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    r = db.get(RecoveryRequest, req_id)
    if not r or r.status != "pending":
        raise HTTPException(404, "Permintaan tidak ditemukan atau sudah diputuskan.")
    if r.user_id == admin.id:
        raise HTTPException(403, "Admin tidak boleh menyetujui permintaannya sendiri.")

    if body.approve:
        doc = db.get(Document, r.document_id)
        if not doc or doc.status != "protected":
            raise HTTPException(409, "Dokumen terkait tidak tersedia untuk pemulihan.")
        exp = now() + timedelta(hours=settings.RECOVERY_VALID_HOURS)
        meta = json.loads(doc.crypto_meta_json or "{}")
        if meta.get("version", 1) >= 3:
            approved_nodes = 0
            for cid in ("legal", "dpo", "audit"):
                try:
                    custodian_client.approve_share(cid, doc.id, r.id, hours=settings.RECOVERY_VALID_HOURS)
                    approved_nodes += 1
                except HTTPException:
                    if cid == "audit" and meta.get("require_custodian_approval"):
                        raise
            if approved_nodes < 2:
                raise HTTPException(503, "Minimal 2 server kustodian eksternal harus online untuk menyetujui pemulihan 3-of-5.")
        else:
            escrow_blobs = json.loads(doc.shares_escrow or "[]")
            x25519_blob = next((b for b in escrow_blobs if isinstance(b, dict) and b.get("custodian") == "admin_x25519"), None)
            if x25519_blob is not None:
                escrow_priv = _admin_escrow_privkey(request, admin)
                if escrow_priv is None:
                    raise HTTPException(409, "Kunci escrow admin belum terbuka di sesi ini. Silakan masuk ulang sebagai admin.")
                buf = bytearray(escrow_priv)
                try:
                    share_b = crypto.unwrap_escrow_b_share(doc.id, x25519_blob, escrow_priv)
                finally:
                    crypto.zeroize(buf)
                commitments = meta.get("commitments")
                if commitments and not crypto.verify_share_commitment(doc.id, share_b, commitments):
                    raise HTTPException(500, "Integritas share escrow gagal diverifikasi.")
                r.grant_enc = crypto.wrap_recovery_grant(r.id, doc.id, r.user_id, share_b, str(int(exp.timestamp())))
        r.status = "approved"
        r.expires_at = exp
    else:
        r.status = "rejected"
        r.grant_enc = None

    r.admin_note, r.decided_at, r.decided_by = body.note, now(), admin.id
    db.commit()
    audit.record(db, admin, "admin.recovery_" + r.status, "recovery", r.id, {"document_id": r.document_id})
    return recovery_view(r, True)


@router.get("/audit")
def audit_list(limit: int = 100, offset: int = 0, action: str | None = None, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    q = select(AuditLog).order_by(AuditLog.id.desc())
    if action:
        q = q.where(AuditLog.action.startswith(action))
    rows = db.execute(q.limit(min(limit, 500)).offset(offset)).scalars()
    return [{"id": a.id, "ts": a.ts.isoformat(), "actor": a.actor_email, "action": a.action, "target_type": a.target_type,
             "target_id": a.target_id, "detail": json.loads(a.detail), "hash": a.hash[:12]} for a in rows]


@router.get("/audit/verify")
def audit_verify(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    return audit.verify_chain(db)


@router.get("/documents")
def all_documents(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    """Hanya metadata. Admin tidak pernah melihat isi dokumen."""
    out = []
    for d in db.execute(select(Document).order_by(Document.created_at.desc()).limit(200)).scalars():
        out.append({"id": d.id, "owner": d.user.email, "filename": d.filename, "status": d.status,
                    "findings": len(json.loads(d.detections_json)), "created_at": d.created_at.isoformat()})
    return out


@router.get("/rules")
def rules(admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    return [{"id": r.id, "name": r.name, "pattern": r.pattern, "risk": r.risk, "enabled": r.enabled, "created_by": r.created_by}
            for r in db.execute(select(CustomRule).order_by(CustomRule.id)).scalars()]


@router.post("/rules")
def rule_create(body: RuleIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    _check_rule(body)
    r = CustomRule(name=body.name, pattern=body.pattern, risk=body.risk, enabled=body.enabled, created_by=admin.email)
    db.add(r)
    db.commit()
    audit.record(db, admin, "admin.rule_create", "rule", str(r.id), {"name": r.name})
    return {"id": r.id}


@router.put("/rules/{rule_id}")
def rule_update(rule_id: int, body: RuleIn, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    r = db.get(CustomRule, rule_id)
    if not r:
        raise HTTPException(404, "Aturan tidak ditemukan.")
    _check_rule(body)
    r.name, r.pattern, r.risk, r.enabled = body.name, body.pattern, body.risk, body.enabled
    db.commit()
    audit.record(db, admin, "admin.rule_update", "rule", str(r.id), {"name": r.name, "enabled": r.enabled})
    return {"ok": True}


@router.delete("/rules/{rule_id}")
def rule_delete(rule_id: int, admin: User = Depends(admin_user), db: Session = Depends(get_db)):
    r = db.get(CustomRule, rule_id)
    if not r:
        raise HTTPException(404, "Aturan tidak ditemukan.")
    db.delete(r)
    db.commit()
    audit.record(db, admin, "admin.rule_delete", "rule", str(rule_id))
    return {"ok": True}
