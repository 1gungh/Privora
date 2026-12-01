from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit
from ..database import get_db
from ..models import Document, RecoveryRequest, User, now
from ..schemas import RecoveryIn
from ..security import current_user

router = APIRouter(prefix="/api/recovery", tags=["recovery"])


def view(r: RecoveryRequest, with_user: bool = False) -> dict:
    out = {"id": r.id, "document_id": r.document_id, "filename": r.document.filename, "reason": r.reason,
           "status": r.status, "admin_note": r.admin_note, "created_at": r.created_at.isoformat(),
           "decided_at": r.decided_at.isoformat() if r.decided_at else None,
           "expires_at": r.expires_at.isoformat() if r.expires_at else None}
    if with_user:
        out["user_email"], out["user_name"] = r.user.email, r.user.name
    return out


@router.get("")
def mine(user: User = Depends(current_user), db: Session = Depends(get_db)):
    rows = db.execute(select(RecoveryRequest).where(RecoveryRequest.user_id == user.id).order_by(RecoveryRequest.created_at.desc())).scalars()
    out = []
    for r in rows:
        if r.status == "approved" and r.expires_at and r.expires_at.replace(tzinfo=now().tzinfo) < now():
            r.status = "expired"
            r.grant_enc = None
            db.commit()
        out.append(view(r))
    return out


@router.post("")
def create(body: RecoveryIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = db.get(Document, body.document_id)
    if not doc or doc.user_id != user.id or doc.status != "protected":
        raise HTTPException(404, "Dokumen terproteksi tidak ditemukan.")
    open_req = db.execute(select(RecoveryRequest).where(RecoveryRequest.document_id == doc.id, RecoveryRequest.status.in_(["pending", "approved"]))).first()
    if open_req:
        raise HTTPException(409, "Sudah ada permintaan aktif untuk dokumen ini.")
    r = RecoveryRequest(document_id=doc.id, user_id=user.id, reason=body.reason.strip())
    db.add(r)
    db.commit()
    audit.record(db, user, "recovery.request", "recovery", r.id, {"document_id": doc.id})
    return view(r)
