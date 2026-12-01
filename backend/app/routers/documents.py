import hashlib
import io
import json
from datetime import timedelta

from docx import Document as DocxDocument
from fastapi import APIRouter, Depends, File, Form, HTTPException, Response, UploadFile
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, crypto, custodian_client
from ..config import settings
from ..database import get_db
from ..detection import CATEGORY_MAP, ENTITY_LABEL, RISK, all_entity_types, detect
from ..extract import ExtractError, extract
from ..models import CustomRule, Document, RecoveryRequest, SystemVault, User, new_id, now
from ..ratelimit import RateLimit
from ..redaction import redact, restore
from ..schemas import ProtectIn, RestoreIn, VerifyShareIn
from ..security import current_user

router = APIRouter(prefix="/api", tags=["documents"])
_scan_rl = RateLimit(30, 60)

_CUSTODIANS_V3 = {
    "1": "Kustodian E — Pemilik Dokumen (Recovery Kit offline, tidak disimpan di server)",
    "2": "Kustodian C — Internal Key Vault (Server Utama :8000, hanya 1 share)",
    "3": "Kustodian A — Server Legal & Kepatuhan (:8001, hanya 1 share)",
    "4": "Kustodian B — Server DPO (:8002, hanya 1 share)",
    "5": "Kustodian D — Server Otoritas Audit Independen (:8003, hanya 1 share)",
}


def _sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _aad_map_v2(doc: Document, redacted_sha256: str) -> bytes:
    return f"PRIVORA-MAP-v2:{doc.id}:{doc.user_id}:{redacted_sha256}".encode("utf-8")


def _aad_map_v1(doc: Document) -> bytes:
    return f"PRIVORA-MAP-v1:{doc.id}:{doc.user_id}".encode("utf-8")


def _own(db: Session, doc_id: str, user: User) -> Document:
    doc = db.get(Document, doc_id)
    if not doc or doc.user_id != user.id:
        raise HTTPException(404, "Dokumen tidak ditemukan.")
    return doc


def _public_crypto(doc: Document) -> dict | None:
    if doc.status != "protected":
        return None
    if doc.crypto_meta_json:
        m = json.loads(doc.crypto_meta_json)
        return {
            "version": m.get("version", 4),
            "cipher": m.get("cipher", "AES-256-GCM"),
            "kdf": m.get("kdf", "HKDF-SHA256"),
            "scheme": m.get("sss", "Shamir-GF256-VSS-3of5"),
            "threshold": m.get("threshold", 3),
            "total_shares": m.get("total", 5),
            "distributed": m.get("distributed", True),
            "require_custodian_approval": m.get("require_custodian_approval", False),
            "has_passphrase_backup": m.get("has_passphrase_backup", False),
            "redacted_sha256_prefix": (m.get("redacted_sha256") or "")[:16],
            "dek_check_prefix": (m.get("dek_check") or "")[:16],
            "custodians": m.get("custodians", _CUSTODIANS_V3),
        }
    return {
        "version": 1,
        "cipher": "AES-256-GCM",
        "kdf": "direct",
        "scheme": "Shamir-GF256",
        "threshold": 3,
        "total_shares": 5,
        "custodians": _CUSTODIANS_V3,
    }


def _meta(doc: Document) -> dict:
    dets = json.loads(doc.detections_json)
    by_risk: dict[str, int] = {}
    for d in dets:
        by_risk[d["risk"]] = by_risk.get(d["risk"], 0) + 1
    return {"id": doc.id, "filename": doc.filename, "format": doc.file_format, "status": doc.status,
            "char_count": doc.char_count, "findings": len(dets), "by_risk": by_risk,
            "placeholder_count": doc.placeholder_count, "replaced_spans": doc.replaced_spans,
            "created_at": doc.created_at.isoformat(), "protected_at": doc.protected_at.isoformat() if doc.protected_at else None,
            "crypto": _public_crypto(doc)}


def purge_expired_sources(db: Session) -> None:
    cutoff = now() - timedelta(minutes=settings.SOURCE_TTL_MINUTES)
    for doc in db.execute(select(Document).where(Document.status == "scanned")).scalars():
        created = doc.created_at if doc.created_at.tzinfo else doc.created_at.replace(tzinfo=cutoff.tzinfo)
        if created < cutoff:
            doc.source_enc, doc.status = None, "expired"
    db.commit()


@router.get("/meta")
def meta():
    return {"categories": [{"name": c, "types": [{"type": t, "label": ENTITY_LABEL[t], "risk": RISK[t]} for t in ts]}
                           for c, ts in CATEGORY_MAP.items()],
            "max_upload_mb": settings.MAX_UPLOAD_BYTES // 1024 // 1024, "formats": ["txt", "pdf", "docx", "csv"],
            "source_ttl_minutes": settings.SOURCE_TTL_MINUTES}


@router.post("/documents/scan", dependencies=[Depends(_scan_rl)])
async def scan(file: UploadFile | None = File(None), text: str | None = Form(None), categories: str | None = Form(None),
               user: User = Depends(current_user), db: Session = Depends(get_db)):
    purge_expired_sources(db)
    cells: list = []
    if file is not None and file.filename:
        raw = await file.read(settings.MAX_UPLOAD_BYTES + 1)
        try:
            content, fmt, cells = extract(file.filename, raw)
        except ExtractError as exc:
            raise HTTPException(422, str(exc))
        filename = file.filename[:255]
    elif text and text.strip():
        if len(text) > settings.MAX_CHARS:
            raise HTTPException(422, "Teks terlalu panjang.")
        content, fmt, filename = text, "txt", "teks-tempel.txt"
    else:
        raise HTTPException(422, "Unggah file atau tempel teks.")

    enabled = all_entity_types()
    if categories is not None:
        names = [c for c in categories.split("|") if c in CATEGORY_MAP]
        enabled = {t for n in names for t in CATEGORY_MAP[n]}
    rules = [{"name": r.name, "pattern": r.pattern, "risk": r.risk}
             for r in db.execute(select(CustomRule).where(CustomRule.enabled.is_(True))).scalars()]
    dets = detect(content, enabled, rules, cells)

    doc = Document(id=new_id(), user_id=user.id, filename=filename, file_format=fmt, char_count=len(content))
    doc.source_enc = crypto.seal_text(content, f"src:{doc.id}")
    doc.detections_json = json.dumps([{k: v for k, v in d.items() if k != "value"} for d in dets])
    db.add(doc)
    db.commit()
    audit.record(db, user, "document.scan", "document", doc.id, {"format": fmt, "chars": len(content), "findings": len(dets)})
    return _meta(doc)


@router.get("/documents")
def list_documents(user: User = Depends(current_user), db: Session = Depends(get_db)):
    purge_expired_sources(db)
    docs = db.execute(select(Document).where(Document.user_id == user.id).order_by(Document.created_at.desc())).scalars()
    return [_meta(d) for d in docs]


@router.get("/documents/{doc_id}")
def get_document(doc_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    return {**_meta(doc), "detections": json.loads(doc.detections_json)}


@router.get("/documents/{doc_id}/review")
def review(doc_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    purge_expired_sources(db)
    db.refresh(doc)
    if doc.status != "scanned" or not doc.source_enc:
        raise HTTPException(409, "Dokumen sudah diproteksi atau sesi review kedaluwarsa. Pindai ulang bila perlu.")
    text = crypto.open_text(doc.source_enc, f"src:{doc.id}")
    dets = json.loads(doc.detections_json)
    for d in dets:
        d["value"] = text[d["start"]:d["end"]]
    return {**_meta(doc), "text": text, "detections": dets}


@router.post("/documents/{doc_id}/protect")
def protect(doc_id: str, body: ProtectIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    if doc.status != "scanned" or not doc.source_enc:
        raise HTTPException(409, "Dokumen tidak berada pada status siap-proteksi.")
    if body.recovery_passphrase is not None and body.recovery_passphrase != "" and len(body.recovery_passphrase) < 6:
        raise HTTPException(422, "Passphrase cadangan minimal 6 karakter.")
    vault = db.get(SystemVault, "escrow")
    if not vault:
        raise HTTPException(500, "Brankas escrow X25519 belum terinisialisasi.")

    text = crypto.open_text(doc.source_enc, f"src:{doc.id}")
    all_dets = json.loads(doc.detections_json)
    selected = all_dets if body.protect_all else [d for d in all_dets if d["id"] in set(body.selected_ids)]
    if not selected:
        raise HTTPException(422, "Pilih minimal satu temuan.")
    try:
        result = redact(text, selected, body.propagate)
    except (ValueError, RuntimeError) as exc:
        raise HTTPException(422, str(exc))

    redacted_text = result["text"]
    redacted_sha = _sha256_hex(redacted_text)
    dek = crypto.new_key()
    dek_buf = bytearray(dek)
    try:
        mapping_blob = crypto.encrypt(
            dek,
            json.dumps(result["mapping"], ensure_ascii=False).encode("utf-8"),
            _aad_map_v2(doc, redacted_sha),
        )
        # Shamir 3-of-5 (k=3, n=5): seluruh 5 share dibagi ke 5 pihak berbeda (1 share per pihak, 0 sisa di admin)
        vss = crypto.split_secret_verifiable(dek, doc.id, total=5, threshold=3)
        by_x = {s["x"]: s for s in vss["shares"]}
        owner_kit_share = crypto.encode_share(doc.id, by_x[1])
        proof_hash = crypto.owner_proof_hash(crypto.owner_proof_token(doc.id, by_x[1]["value"]))

        owner_backup = None
        if body.recovery_passphrase:
            owner_backup = crypto.wrap_secret_with_password(
                by_x[1]["value"], body.recovery_passphrase, f"owner-share-1:{doc.id}:{user.id}"
            )

        # Distribusikan Share #3 (Legal), #4 (DPO), #5 (Audit Independen) ke 3 Server Kustodian Terpisah
        receipts = []
        try:
            receipts.append(custodian_client.deposit_share("legal", doc.id, user.id, by_x[3], vss["commitments"]["3"], proof_hash, False))
            receipts.append(custodian_client.deposit_share("dpo", doc.id, user.id, by_x[4], vss["commitments"]["4"], proof_hash, False))
            receipts.append(custodian_client.deposit_share("audit", doc.id, user.id, by_x[5], vss["commitments"]["5"], proof_hash, body.require_custodian_approval))
        except HTTPException:
            for cid in ("legal", "dpo", "audit"):
                custodian_client.delete_share(cid, doc.id)
            raise

        doc.mapping_enc = json.dumps(mapping_blob)
        doc.shares_server = json.dumps(crypto.wrap_server_share(doc.id, by_x[2]))  # HANYA 1 share (#2) di server utama
        doc.shares_escrow = json.dumps({
            "distributed": True,
            "nodes": receipts,
            "require_custodian_approval": body.require_custodian_approval,
        })
        doc.owner_share_enc = owner_backup
        doc.crypto_meta_json = json.dumps({
            "version": 4,
            "cipher": "AES-256-GCM",
            "kdf": "HKDF-SHA256",
            "sss": "Shamir-GF256-VSS-3of5",
            "threshold": 3,
            "total": 5,
            "distributed": True,
            "require_custodian_approval": body.require_custodian_approval,
            "has_passphrase_backup": bool(owner_backup),
            "redacted_sha256": redacted_sha,
            "dek_check": vss["dek_check"],
            "commitments": vss["commitments"],
            "custodians": _CUSTODIANS_V3,
        })
    finally:
        crypto.zeroize(dek_buf)

    doc.redacted_text = redacted_text
    doc.placeholder_count = len(result["mapping"])
    doc.replaced_spans = result["replaced_spans"]
    doc.status, doc.protected_at, doc.source_enc = "protected", now(), None
    db.commit()
    audit.record(
        db, user, "document.protect", "document", doc.id,
        {
            "placeholders": doc.placeholder_count,
            "spans": doc.replaced_spans,
            "propagate": body.propagate,
            "sss": "3-of-5-distributed",
            "require_custodian_approval": body.require_custodian_approval,
        },
    )
    return {
        **_meta(doc),
        "redacted_text": doc.redacted_text,
        "residual": result["residual"],
        "recovery_kit": {
            "document_id": doc.id,
            "filename": doc.filename,
            "scheme": "Shamir 3-of-5 VSS (k=3, n=5 · 1 Share per Kustodian, 0 Sisa di Admin)",
            "threshold": 3,
            "total_shares": 5,
            "created_at": doc.protected_at.isoformat(),
            "shares": [owner_kit_share],
            "custodians": _CUSTODIANS_V3,
            "note": "Share #1 (Pemilik Dokumen) ini hanya ditampilkan SEKALI dan tidak disimpan di server mana pun. "
                    "Ke-4 share lainnya disebar 1-per-pihak ke Main Server (#2), Legal (#3), DPO (#4), dan Audit (#5). "
                    "Untuk memulihkan data asli cukup 3 dari 5 share aktif (tahan terhadap hingga 2 node offline/rusak).",
        },
    }


@router.get("/documents/{doc_id}/protected")
def protected(doc_id: str, format: str = "json", user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    if doc.status != "protected":
        raise HTTPException(409, "Dokumen belum diproteksi.")
    audit.record(db, user, "document.export", "document", doc.id, {"format": format})
    base = doc.filename.rsplit(".", 1)[0]
    if format == "txt":
        return Response(doc.redacted_text, media_type="text/plain; charset=utf-8",
                        headers={"Content-Disposition": f'attachment; filename="protected_{_safe(base)}.txt"'})
    if format == "docx":
        out = DocxDocument()
        for line in (doc.redacted_text or "").split("\n"):
            out.add_paragraph(line)
        buf = io.BytesIO()
        out.save(buf)
        return Response(buf.getvalue(), media_type="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                        headers={"Content-Disposition": f'attachment; filename="protected_{_safe(base)}.docx"'})
    return {**_meta(doc), "redacted_text": doc.redacted_text}


def _safe(name: str) -> str:
    return "".join(c if c.isalnum() or c in "-_" else "_" for c in name)[:80] or "dokumen"


@router.delete("/documents/{doc_id}")
def delete_document(doc_id: str, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    for cid in ("legal", "dpo", "audit"):
        custodian_client.delete_share(cid, doc.id)
    for r in db.execute(select(RecoveryRequest).where(RecoveryRequest.document_id == doc.id)).scalars():
        db.delete(r)
    db.delete(doc)
    db.commit()
    audit.record(db, user, "document.delete", "document", doc_id)
    return {"ok": True}


@router.post("/documents/{doc_id}/verify-share")
def verify_share(doc_id: str, body: VerifyShareIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    if doc.status != "protected":
        raise HTTPException(409, "Dokumen belum diproteksi.")
    try:
        share = crypto.decode_share(body.share, doc.id)
    except ValueError as exc:
        return {"valid": False, "share_x": None, "detail": str(exc)}
    meta = json.loads(doc.crypto_meta_json or "{}")
    commitments = meta.get("commitments")
    ok = crypto.verify_share_commitment(doc.id, share, commitments) if commitments else True
    return {
        "valid": ok,
        "share_x": share["x"],
        "custodian": _CUSTODIANS_V3.get(str(share["x"]), f"Share #{share['x']}"),
        "detail": "Share valid dan cocok dengan komitmen VSS dokumen." if ok else "Komitmen VSS share tidak cocok dengan dokumen.",
    }


@router.post("/documents/{doc_id}/restore")
def restore_document(doc_id: str, body: RestoreIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    doc = _own(db, doc_id, user)
    if doc.status != "protected":
        raise HTTPException(409, "Dokumen belum diproteksi.")

    meta = json.loads(doc.crypto_meta_json or "{}")
    version = meta.get("version", 1)
    if version >= 3:
        return _restore_distributed(doc, body, user, db, meta)

    # Kompatibilitas mundur dokumen v1/v2 lama
    server_share = crypto.unwrap_server_share(doc.id, json.loads(doc.shares_server))
    commitments = meta.get("commitments")
    dek_check = meta.get("dek_check")
    method, req = "kit", None
    try:
        user_shares = [crypto.decode_share(s, doc.id) for s in body.shares if s.strip()]
        shares: list[dict] = list(user_shares)
        if body.recovery_request_id:
            req = db.get(RecoveryRequest, body.recovery_request_id)
            if not req or req.user_id != user.id or req.document_id != doc.id:
                raise ValueError("Permintaan pemulihan tidak ditemukan.")
            exp = req.expires_at.replace(tzinfo=now().tzinfo) if req.expires_at and not req.expires_at.tzinfo else req.expires_at
            if req.status != "approved" or not exp or exp < now():
                raise ValueError("Permintaan pemulihan belum disetujui, sudah dipakai, atau kedaluwarsa.")
            shares.append(server_share)
            for eb in json.loads(doc.shares_escrow or "[]"):
                if isinstance(eb, dict) and eb.get("custodian") != "admin_x25519":
                    shares.append(crypto.unwrap_escrow_a_share(doc.id, eb))
            if req.grant_enc:
                shares.append(crypto.unwrap_recovery_grant(req.id, doc.id, user.id, req.grant_enc, str(int(exp.timestamp()))))
            method = "admin-approved"
        else:
            if not shares:
                raise ValueError("Masukkan share dari recovery kit.")
            if body.include_server_share and all(s["x"] != server_share["x"] for s in shares):
                shares.append(server_share)

        if version >= 2 and commitments:
            dek, _ = crypto.combine_shares_verifiable(
                shares, threshold=meta.get("threshold", 3), doc_id=doc.id, commitments=commitments, dek_check=dek_check
            )
            expected_sha = meta.get("redacted_sha256")
            aad = _aad_map_v2(doc, expected_sha or _sha256_hex(doc.redacted_text or ""))
        else:
            dek = crypto.combine_shares(shares, 3)
            aad = _aad_map_v1(doc)
        mapping = json.loads(crypto.decrypt(dek, json.loads(doc.mapping_enc), aad))
    except ValueError as exc:
        audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
        raise HTTPException(400, str(exc))
    except Exception:
        audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
        raise HTTPException(400, "Share tidak cocok atau data termanipulasi (autentikasi AES-GCM gagal).")

    if req is not None:
        req.status = "used"
        req.grant_enc = None
        db.commit()
    out = restore(body.text, mapping)
    audit.record(db, user, "document.restore", "document", doc.id, {"method": method, "restored": out["restored"]})
    return out


def _restore_distributed(doc: Document, body: RestoreIn, user: User, db: Session, meta: dict) -> dict:
    threshold = int(meta.get("threshold", 3))
    commitments = meta.get("commitments")
    dek_check = meta.get("dek_check")
    require_approval = bool(meta.get("require_custodian_approval"))
    method = "3of5-distributed" if threshold == 3 else "5of5-distributed"
    req: RecoveryRequest | None = None

    if body.recovery_request_id:
        req = db.get(RecoveryRequest, body.recovery_request_id)
        if not req or req.user_id != user.id or req.document_id != doc.id:
            audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": "approved-recovery"})
            raise HTTPException(400, "Permintaan pemulihan tidak ditemukan.")
        exp = req.expires_at.replace(tzinfo=now().tzinfo) if req.expires_at and not req.expires_at.tzinfo else req.expires_at
        if req.status != "approved" or not exp or exp < now():
            audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": "approved-recovery"})
            raise HTTPException(400, "Permintaan pemulihan belum disetujui, sudah dipakai, atau kedaluwarsa.")
        method = "approved-recovery"
    elif require_approval:
        audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": "governed"})
        raise HTTPException(403, "Dokumen ini mengaktifkan Governance Lock: persetujuan admin/otoritas wajib dilampirkan.")

    shares: list[dict] = []
    try:
        user_shares = [crypto.decode_share(s, doc.id) for s in body.shares if s.strip()]
    except ValueError as exc:
        audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
        raise HTTPException(400, str(exc))

    shares.extend(user_shares)
    share1 = next((s for s in shares if s["x"] == 1), None)
    if share1 is None and body.recovery_passphrase:
        if not doc.owner_share_enc:
            raise HTTPException(400, "Dokumen ini tidak memiliki cadangan passphrase; masukkan Share #1 (PRV2).")
        try:
            s1_val = crypto.unwrap_secret_with_password(
                doc.owner_share_enc, body.recovery_passphrase, f"owner-share-1:{doc.id}:{user.id}"
            )
            share1 = {"x": 1, "value": s1_val}
            shares.append(share1)
        except Exception:
            audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
            raise HTTPException(400, "Passphrase pemulihan pemilik salah.")

    # Tanpa Share #1 dan tanpa persetujuan admin yang sah -> server kustodian menolak merilis share
    owner_token = crypto.owner_proof_token(doc.id, share1["value"]) if share1 else ""
    present_x = {s["x"] for s in shares}

    if len(present_x) < threshold:
        if 2 not in present_x and body.include_server_share:
            shares.append(crypto.unwrap_server_share(doc.id, json.loads(doc.shares_server)))
            present_x.add(2)

        node_errors: list[tuple[int, str]] = []
        for idx, cid in ((3, "legal"), (4, "dpo"), (5, "audit")):
            if idx in present_x:
                continue
            # Untuk 3-of-5 dengan Governance Lock, Audit (#5) ikut diverifikasi saat recovery_request_id aktif
            if len(present_x) >= threshold and not (require_approval and cid == "audit"):
                continue
            try:
                sh = custodian_client.release_share(cid, doc.id, user.id, body.recovery_request_id, owner_token)
                shares.append(sh)
                present_x.add(idx)
            except HTTPException as exc:
                node_errors.append((exc.status_code, exc.detail))

        if len(present_x) < threshold:
            audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
            if node_errors:
                # Prioritaskan 503 bila node offline, atau 403 bila ditolak karena belum ada Share #1 / approval
                statuses = [st for st, _ in node_errors]
                if 503 in statuses and 403 not in statuses:
                    raise HTTPException(503, node_errors[0][1])
                if 403 in statuses:
                    raise HTTPException(403, node_errors[0][1])
            raise HTTPException(400, f"Butuh minimal {threshold} dari 5 share aktif (tersedia {len(present_x)}).")

    share_bufs = [bytearray(s["value"]) for s in shares]
    try:
        dek, rejected = crypto.combine_shares_verifiable(
            shares, threshold=threshold, doc_id=doc.id, commitments=commitments, dek_check=dek_check
        )
        expected_sha = meta.get("redacted_sha256")
        if expected_sha and _sha256_hex(doc.redacted_text or "") != expected_sha:
            raise RuntimeError("Integritas teks terlindungi di database termanipulasi.")
        aad = _aad_map_v2(doc, expected_sha or _sha256_hex(doc.redacted_text or ""))
        dek_buf = bytearray(dek)
        try:
            mapping = json.loads(crypto.decrypt(dek, json.loads(doc.mapping_enc), aad))
        finally:
            crypto.zeroize(dek_buf)
    except ValueError as exc:
        audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
        raise HTTPException(400, str(exc))
    except Exception:
        audit.record(db, user, "document.restore_failed", "document", doc.id, {"method": method})
        raise HTTPException(400, "Rekonstruksi share atau autentikasi AES-GCM gagal.")
    finally:
        for b in share_bufs:
            crypto.zeroize(b)

    if req is not None:
        req.status = "used"
        req.grant_enc = None
        db.commit()

    out = restore(body.text, mapping)
    out["custodians_verified"] = threshold
    out["threshold"] = threshold
    out["total_shares"] = 5
    if rejected:
        out["warnings"] = [f"Share #{x} gagal verifikasi komitmen dan diabaikan; pemulihan tetap sukses dengan {threshold} share valid." for x in rejected]
    audit.record(db, user, "document.restore", "document", doc.id, {"method": method, "restored": out["restored"], "threshold": threshold})
    return out


@router.get("/stats/me")
def my_stats(user: User = Depends(current_user), db: Session = Depends(get_db)):
    purge_expired_sources(db)
    docs = list(db.execute(select(Document).where(Document.user_id == user.id)).scalars())
    by_type: dict[str, int] = {}
    by_risk: dict[str, int] = {}
    total = 0
    for d in docs:
        for f in json.loads(d.detections_json):
            by_type[f["entity_type"]] = by_type.get(f["entity_type"], 0) + 1
            by_risk[f["risk"]] = by_risk.get(f["risk"], 0) + 1
            total += 1
    pending = db.execute(select(RecoveryRequest).where(RecoveryRequest.user_id == user.id,
                                                       RecoveryRequest.status.in_(["pending", "approved"]))).scalars().all()
    return {"documents": len(docs), "protected": sum(d.status == "protected" for d in docs), "findings": total,
            "placeholders": sum(d.placeholder_count for d in docs), "by_type": by_type, "by_risk": by_risk,
            "open_recovery": len(pending), "recent": [_meta(d) for d in sorted(docs, key=lambda d: d.created_at, reverse=True)[:5]],
            "labels": ENTITY_LABEL}
