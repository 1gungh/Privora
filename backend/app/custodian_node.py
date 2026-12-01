"""Microservice Server Kustodian Independen PRIVORA (Legal / DPO / Audit Independen).
Setiap server hanya menyimpan tepat 1 share per dokumen di database terpisah dengan kunci & X25519 sendiri.
Rilis share mewajibkan bukti kepemilikan Share #1 (`owner_token`) ATAU persetujuan pemulihan terotorisasi (`approved_until`).
"""
from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import sqlite3
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request

from . import crypto
from .config import settings

CUSTODIAN_LABELS = {
    "legal": "Kustodian A — Legal & Kepatuhan",
    "dpo": "Kustodian B — Data Protection Officer (DPO)",
    "audit": "Kustodian D — Otoritas Audit Independen",
}


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _init_db(db_path: Path, custodian_id: str, sym_key: bytes) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(
        """
        CREATE TABLE IF NOT EXISTS node_identity (
            id TEXT PRIMARY KEY,
            pubkey_b64 TEXT NOT NULL,
            privkey_enc TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS stored_shares (
            doc_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL,
            share_x INTEGER NOT NULL,
            sealed_json TEXT NOT NULL,
            commitment TEXT NOT NULL,
            owner_proof_hash TEXT,
            require_approval INTEGER NOT NULL DEFAULT 0,
            approved_until TEXT,
            approval_ref TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS node_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            action TEXT NOT NULL,
            doc_id TEXT NOT NULL,
            detail TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            hash TEXT NOT NULL
        );
        """
    )
    cols = {r[1] for r in conn.execute("PRAGMA table_info(stored_shares)").fetchall()}
    if "owner_proof_hash" not in cols:
        conn.execute("ALTER TABLE stored_shares ADD COLUMN owner_proof_hash TEXT")
        conn.commit()

    row = conn.execute("SELECT id, privkey_enc FROM node_identity WHERE id = 'self'").fetchone()
    need_init = row is None
    if row is not None:
        try:
            crypto.decrypt(sym_key, json.loads(row["privkey_enc"]), f"NODE-PRIV:{custodian_id}".encode("utf-8"))
        except Exception:
            cnt = conn.execute("SELECT COUNT(*) FROM stored_shares").fetchone()[0]
            if cnt == 0:
                conn.execute("DELETE FROM node_identity WHERE id = 'self'")
                conn.commit()
                need_init = True
            else:
                raise RuntimeError(f"Kunci node kustodian '{custodian_id}' tidak cocok dengan database {db_path}.")
    if need_init:
        pub, priv = crypto.generate_x25519_pair()
        priv_buf = bytearray(priv)
        try:
            enc = json.dumps(crypto.encrypt(sym_key, priv, f"NODE-PRIV:{custodian_id}".encode("utf-8")))
            conn.execute(
                "INSERT INTO node_identity (id, pubkey_b64, privkey_enc, created_at) VALUES (?, ?, ?, ?)",
                ("self", pub, enc, _now_iso()),
            )
            conn.commit()
        finally:
            crypto.zeroize(priv_buf)
    return conn


def _record_audit(conn: sqlite3.Connection, action: str, doc_id: str, detail: dict) -> None:
    last = conn.execute("SELECT hash FROM node_audit ORDER BY id DESC LIMIT 1").fetchone()
    prev = last["hash"] if last else ("0" * 64)
    ts = _now_iso()
    detail_s = json.dumps(detail, sort_keys=True, ensure_ascii=False)
    body = json.dumps([ts, action, doc_id, detail_s], separators=(",", ":"), ensure_ascii=False)
    h = hashlib.sha256((prev + body).encode("utf-8")).hexdigest()
    conn.execute(
        "INSERT INTO node_audit (ts, action, doc_id, detail, prev_hash, hash) VALUES (?, ?, ?, ?, ?, ?)",
        (ts, action, doc_id, detail_s, prev, h),
    )
    conn.commit()


def _verify_audit(conn: sqlite3.Connection) -> dict:
    prev = "0" * 64
    count = 0
    for row in conn.execute("SELECT * FROM node_audit ORDER BY id ASC").fetchall():
        body = json.dumps([row["ts"], row["action"], row["doc_id"], row["detail"]], separators=(",", ":"), ensure_ascii=False)
        expect = hashlib.sha256((prev + body).encode("utf-8")).hexdigest()
        if row["prev_hash"] != prev or row["hash"] != expect:
            return {"valid": False, "checked": count, "broken_at": row["id"]}
        prev = row["hash"]
        count += 1
    return {"valid": True, "checked": count, "broken_at": None}


class CustodianVaultService:
    """Layanan brankas independen per kustodian (masing-masing hanya memegang 1 dari 5 share)."""

    def __init__(self, custodian_id: str, db_path: Path | None = None, node_key: bytes | None = None):
        if custodian_id not in CUSTODIAN_LABELS:
            raise ValueError(f"Peran kustodian tidak dikenal: {custodian_id}")
        self.custodian_id = custodian_id
        self.label = CUSTODIAN_LABELS[custodian_id]
        actual_db = db_path or (settings.VAULT_DIR / f"custodian_{custodian_id}.db")
        master_node_key = node_key or settings.CUSTODIAN_KEYS[custodian_id]
        self.sym_key = crypto.custodian_sym_key(custodian_id, master_node_key)
        self.conn = _init_db(actual_db, custodian_id, self.sym_key)

    def verify_hmac(self, method: str, path: str, body: bytes, ts: str, sig: str) -> None:
        if not ts or not sig:
            raise HTTPException(401, "Tanda tangan antar-server tidak ditemukan.")
        try:
            ts_int = int(ts)
        except ValueError:
            raise HTTPException(401, "Header timestamp tidak valid.")
        if abs(int(time.time()) - ts_int) > 300:
            raise HTTPException(401, "Timestamp permintaan kedaluwarsa.")
        if not crypto.verify_interservice(sig, method, path, body, ts):
            raise HTTPException(401, "Autentikasi HMAC antar-server gagal.")

    def get_pubkey(self) -> dict:
        ident = self.conn.execute("SELECT pubkey_b64 FROM node_identity WHERE id = 'self'").fetchone()
        return {"custodian_id": self.custodian_id, "name": self.label, "pubkey": ident["pubkey_b64"]}

    def store_share(self, data: dict) -> dict:
        doc_id = data["doc_id"]
        user_id = data["user_id"]
        share_x = int(data["share_x"])
        sealed_blob = data["sealed_blob"]
        commitment = data["commitment"]
        owner_proof_hash = data.get("owner_proof_hash") or ""
        require_approval = 1 if data.get("require_approval") else 0

        ident = self.conn.execute("SELECT privkey_enc FROM node_identity WHERE id = 'self'").fetchone()
        priv = crypto.decrypt(self.sym_key, json.loads(ident["privkey_enc"]), f"NODE-PRIV:{self.custodian_id}".encode("utf-8"))
        priv_buf = bytearray(priv)
        share_buf: bytearray | None = None
        try:
            aad_x25519 = f"custodian-deposit-v2:{self.custodian_id}:{doc_id}:{user_id}:{share_x}".encode("utf-8")
            share_bytes = crypto.open_with_privkey(priv, sealed_blob, aad_x25519)
            share_buf = bytearray(share_bytes)
            if crypto.share_commitment(doc_id, share_x, share_bytes) != commitment:
                raise HTTPException(422, "Komitmen VSS share tidak cocok di node kustodian.")
            at_rest = crypto.encrypt(
                self.sym_key, share_bytes, f"NODE-SHARE:{self.custodian_id}:{doc_id}:{user_id}:{share_x}".encode("utf-8")
            )
            self.conn.execute(
                """
                INSERT OR REPLACE INTO stored_shares
                    (doc_id, user_id, share_x, sealed_json, commitment, owner_proof_hash, require_approval, approved_until, approval_ref, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)
                """,
                (doc_id, user_id, share_x, json.dumps(at_rest), commitment, owner_proof_hash, require_approval, _now_iso()),
            )
            self.conn.commit()
            _record_audit(self.conn, "custodian.store_share", doc_id, {"x": share_x, "require_approval": bool(require_approval)})
        finally:
            crypto.zeroize(priv_buf)
            crypto.zeroize(share_buf)
        return {"ok": True, "custodian_id": self.custodian_id, "share_x": share_x}

    def approve_share(self, doc_id: str, data: dict) -> dict:
        row = self.conn.execute("SELECT * FROM stored_shares WHERE doc_id = ?", (doc_id,)).fetchone()
        if not row:
            raise HTTPException(404, f"Share dokumen tidak ditemukan di {self.label}.")
        hours = int(data.get("hours", 24))
        exp = (datetime.now(timezone.utc) + timedelta(hours=hours)).isoformat()
        self.conn.execute(
            "UPDATE stored_shares SET approved_until = ?, approval_ref = ? WHERE doc_id = ?",
            (exp, data.get("recovery_request_id", ""), doc_id),
        )
        self.conn.commit()
        _record_audit(self.conn, "custodian.approve_release", doc_id, {"x": row["share_x"], "expires": exp})
        return {"ok": True, "expires_at": exp}

    def release_share(self, doc_id: str, data: dict) -> dict:
        user_id = data["user_id"]
        req_id = data.get("recovery_request_id") or ""
        owner_token = data.get("owner_token") or ""
        row = self.conn.execute("SELECT * FROM stored_shares WHERE doc_id = ? AND user_id = ?", (doc_id, user_id)).fetchone()
        if not row:
            raise HTTPException(404, f"Share tidak ditemukan di {self.label}.")

        has_owner_proof = bool(
            owner_token
            and row["owner_proof_hash"]
            and hmac.compare_digest(crypto.owner_proof_hash(owner_token), row["owner_proof_hash"])
        )

        has_valid_approval = False
        exp_s = row["approved_until"]
        if exp_s:
            exp = datetime.fromisoformat(exp_s)
            if exp >= datetime.now(timezone.utc) and (not row["approval_ref"] or not req_id or row["approval_ref"] == req_id):
                has_valid_approval = True

        if row["require_approval"]:
            if not has_valid_approval:
                raise HTTPException(403, f"Kustodian {self.label} mengaktifkan Governance Lock: wajib persetujuan admin.")
        else:
            if not (has_owner_proof or has_valid_approval):
                raise HTTPException(
                    403,
                    f"{self.label} menolak rilis tanpa bukti Share #1 pemilik atau persetujuan pemulihan terotorisasi.",
                )

        if has_valid_approval and (not has_owner_proof or row["require_approval"]):
            self.conn.execute("UPDATE stored_shares SET approved_until = NULL, approval_ref = NULL WHERE doc_id = ?", (doc_id,))
            self.conn.commit()

        share_bytes = crypto.decrypt(
            self.sym_key,
            json.loads(row["sealed_json"]),
            f"NODE-SHARE:{self.custodian_id}:{doc_id}:{user_id}:{row['share_x']}".encode("utf-8"),
        )
        share_buf = bytearray(share_bytes)
        try:
            val_b64 = crypto.b64e(share_bytes)
            _record_audit(self.conn, "custodian.release_share", doc_id, {"x": row["share_x"], "via": "owner" if has_owner_proof else "approval"})
            return {"custodian_id": self.custodian_id, "name": self.label, "x": row["share_x"], "value_b64": val_b64}
        finally:
            crypto.zeroize(share_buf)

    def delete_share(self, doc_id: str) -> dict:
        self.conn.execute("DELETE FROM stored_shares WHERE doc_id = ?", (doc_id,))
        self.conn.commit()
        _record_audit(self.conn, "custodian.delete_share", doc_id, {})
        return {"ok": True}

    def stats(self) -> dict:
        cnt = self.conn.execute("SELECT COUNT(*) AS c FROM stored_shares").fetchone()["c"]
        ident = self.conn.execute("SELECT pubkey_b64 FROM node_identity WHERE id = 'self'").fetchone()
        return {
            "custodian_id": self.custodian_id,
            "name": self.label,
            "stored_shares": cnt,
            "pubkey_prefix": ident["pubkey_b64"][:16],
            "audit_chain": _verify_audit(self.conn),
        }


def create_custodian_app(custodian_id: str, db_path: Path | None = None, node_key: bytes | None = None) -> FastAPI:
    svc = CustodianVaultService(custodian_id, db_path=db_path, node_key=node_key)
    node_app = FastAPI(title=f"PRIVORA Custodian Node — {svc.label}", version="2.3")

    async def _auth(request: Request) -> bytes:
        body = await request.body()
        svc.verify_hmac(
            request.method,
            request.url.path,
            body,
            request.headers.get("X-Privora-Ts", ""),
            request.headers.get("X-Privora-Sig", ""),
        )
        return body

    @node_app.get("/health")
    def health():
        return {"status": "ok", **svc.get_pubkey()}

    @node_app.get("/api/custodian/pubkey")
    async def get_pubkey(request: Request):
        await _auth(request)
        return svc.get_pubkey()

    @node_app.post("/api/custodian/shares")
    async def store_share(request: Request):
        raw = await _auth(request)
        return svc.store_share(json.loads(raw.decode("utf-8")))

    @node_app.post("/api/custodian/shares/{doc_id}/approve")
    async def approve_share(doc_id: str, request: Request):
        raw = await _auth(request)
        return svc.approve_share(doc_id, json.loads(raw.decode("utf-8")))

    @node_app.post("/api/custodian/shares/{doc_id}/release")
    async def release_share(doc_id: str, request: Request):
        raw = await _auth(request)
        return svc.release_share(doc_id, json.loads(raw.decode("utf-8")))

    @node_app.delete("/api/custodian/shares/{doc_id}")
    async def delete_share(doc_id: str, request: Request):
        await _auth(request)
        return svc.delete_share(doc_id)

    @node_app.get("/api/custodian/stats")
    async def stats(request: Request):
        await _auth(request)
        return svc.stats()

    return node_app


def main():
    parser = argparse.ArgumentParser(description="PRIVORA Custodian Microservice")
    parser.add_argument("--role", required=True, choices=list(CUSTODIAN_LABELS))
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()

    import uvicorn
    app = create_custodian_app(args.role)
    uvicorn.run(app, host=args.host, port=args.port)


if __name__ == "__main__":
    main()
