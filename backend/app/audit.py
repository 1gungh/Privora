"""Audit log berantai-hash: mengubah/menghapus entri lama akan terdeteksi saat verifikasi."""
import hashlib
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import AuditLog, User, now

GENESIS = "0" * 64


def _digest(prev: str, ts: str, actor_id, action, target_type, target_id, detail: str) -> str:
    body = json.dumps([ts, actor_id, action, target_type, target_id, detail], ensure_ascii=False, separators=(",", ":"))
    return hashlib.sha256((prev + body).encode()).hexdigest()


def record(db: Session, actor: User | None, action: str, target_type: str = "", target_id: str = "", detail: dict | None = None) -> None:
    """Jangan pernah memasukkan nilai sensitif ke `detail` - hanya hitungan/jenis."""
    last = db.execute(select(AuditLog).order_by(AuditLog.id.desc()).limit(1)).scalar_one_or_none()
    prev = last.hash if last else GENESIS
    ts = now()
    detail_s = json.dumps(detail or {}, ensure_ascii=False, sort_keys=True)
    h = _digest(prev, ts.isoformat(), actor.id if actor else None, action, target_type, target_id, detail_s)
    db.add(AuditLog(ts=ts, actor_id=actor.id if actor else None, actor_email=actor.email if actor else "system",
                    action=action, target_type=target_type, target_id=target_id, detail=detail_s, prev_hash=prev, hash=h))
    db.commit()


def verify_chain(db: Session) -> dict:
    prev = GENESIS
    count = 0
    for row in db.execute(select(AuditLog).order_by(AuditLog.id)).scalars():
        ts = row.ts.replace(tzinfo=row.ts.tzinfo or __import__("datetime").timezone.utc)
        expect = _digest(prev, ts.isoformat(), row.actor_id, row.action, row.target_type, row.target_id, row.detail)
        if row.prev_hash != prev or row.hash != expect:
            return {"valid": False, "checked": count, "broken_at": row.id}
        prev = row.hash
        count += 1
    return {"valid": True, "checked": count, "broken_at": None}
