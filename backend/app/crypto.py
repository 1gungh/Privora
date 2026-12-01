"""Kriptografi PRIVORA v2.2:
- AES-256-GCM (Authenticated Encryption with Associated Data)
- HKDF-SHA256 pemisahan domain kunci
- Verifiable Shamir Secret Sharing (t-of-n, default STRICT 5-of-5) di GF(256) dengan tabel log/exp + komitmen SHA-256
- X25519 Ephemeral-Static Envelope Encryption untuk tiap server kustodian independen & admin approval
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import itertools
import json
import os
import secrets

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .config import settings

_EPHEMERAL_SESSION_KEY = AESGCM.generate_key(bit_length=256)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def _u64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def _u64d(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def zeroize(buf: bytearray | None) -> None:
    """Timpa buffer sensitif di memori dengan nol."""
    if isinstance(buf, bytearray):
        for i in range(len(buf)):
            buf[i] = 0


# ---------- HKDF-SHA256 Key Hierarchy ----------
def derive_key(ikm: bytes, info: bytes, salt: bytes = b"PRIVORA-KDF-v2") -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(ikm)


def source_key() -> bytes:
    return derive_key(settings.MASTER_KEY, b"privora-source-temp-v2")


def server_share_key() -> bytes:
    return derive_key(settings.MASTER_KEY, b"privora-server-share-v2")


def escrow_vault_key() -> bytes:
    return derive_key(settings.ESCROW_KEY, b"privora-escrow-custodian-a-v2")


def grant_key() -> bytes:
    return derive_key(settings.MASTER_KEY, b"privora-recovery-grant-v2")


def custodian_sym_key(custodian_id: str, master_node_key: bytes) -> bytes:
    return derive_key(master_node_key, f"privora-custodian-{custodian_id}-v2".encode("utf-8"))


# ---------- AES-256-GCM ----------
def new_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def encrypt(key: bytes, plaintext: bytes, aad: bytes) -> dict:
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {"alg": "AES-256-GCM", "nonce": b64e(nonce), "ct": b64e(ct)}


def decrypt(key: bytes, blob: dict, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(b64d(blob["nonce"]), b64d(blob["ct"]), aad)


def seal_text(text: str, aad: str) -> str:
    return json.dumps(encrypt(source_key(), text.encode("utf-8"), aad.encode("utf-8")))


def open_text(blob: str, aad: str) -> str:
    try:
        return decrypt(source_key(), json.loads(blob), aad.encode("utf-8")).decode("utf-8")
    except Exception:
        return decrypt(settings.MASTER_KEY, json.loads(blob), aad.encode("utf-8")).decode("utf-8")


# ---------- X25519 + Scrypt Key Wrapping ----------
def generate_x25519_pair() -> tuple[str, bytes]:
    priv = X25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    priv_raw = priv.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
    return b64e(pub_raw), priv_raw


def seal_for_pubkey(pub_b64: str, plaintext: bytes, aad: bytes) -> dict:
    peer_pub = X25519PublicKey.from_public_bytes(b64d(pub_b64))
    eph_priv = X25519PrivateKey.generate()
    eph_pub_raw = eph_priv.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    shared = eph_priv.exchange(peer_pub)
    sym = derive_key(shared, b"privora-x25519-envelope-v2|" + aad, salt=eph_pub_raw)
    blob = encrypt(sym, plaintext, aad + eph_pub_raw)
    return {"alg": "X25519-HKDF-AES256GCM", "epk": b64e(eph_pub_raw), **blob}


def open_with_privkey(priv_raw: bytes, blob: dict, aad: bytes) -> bytes:
    eph_pub_raw = b64d(blob["epk"])
    priv = X25519PrivateKey.from_private_bytes(priv_raw)
    shared = priv.exchange(X25519PublicKey.from_public_bytes(eph_pub_raw))
    sym = derive_key(shared, b"privora-x25519-envelope-v2|" + aad, salt=eph_pub_raw)
    return decrypt(sym, blob, aad + eph_pub_raw)


def _kek_from_password(password: str, salt: bytes) -> bytes:
    return hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=32)


def wrap_secret_with_password(secret: bytes, password: str, context: str) -> str:
    salt = os.urandom(16)
    kek = _kek_from_password(password, salt)
    blob = encrypt(kek, secret, context.encode("utf-8") + salt)
    return json.dumps({"salt": b64e(salt), **blob})


def unwrap_secret_with_password(wrapped_json: str, password: str, context: str) -> bytes:
    obj = json.loads(wrapped_json)
    salt = b64d(obj["salt"])
    kek = _kek_from_password(password, salt)
    return decrypt(kek, obj, context.encode("utf-8") + salt)


def seal_session_secret(secret: bytes, user_id: str) -> str:
    return json.dumps(encrypt(_EPHEMERAL_SESSION_KEY, secret, f"escrow-session:{user_id}".encode("utf-8")))


def open_session_secret(token: str, user_id: str) -> bytes:
    return decrypt(_EPHEMERAL_SESSION_KEY, json.loads(token), f"escrow-session:{user_id}".encode("utf-8"))


# ---------- GF(256) Fast Tables (Polinomial AES 0x11B, generator 0x03) ----------
def _build_gf_tables() -> tuple[list[int], list[int]]:
    exp = [0] * 512
    log = [0] * 256
    x = 1
    for i in range(255):
        exp[i] = x
        log[x] = i
        x2 = (x << 1) ^ (0x11B if (x & 0x80) else 0)
        x = (x2 ^ x) & 0xFF
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_EXP, _LOG = _build_gf_tables()


def _mul(a: int, b: int) -> int:
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _inv(v: int) -> int:
    if v == 0:
        raise ValueError("Tidak ada invers untuk nol.")
    return _EXP[255 - _LOG[v]]


# ---------- Verifiable Shamir Secret Sharing (t-of-n, default 3-of-5 di GF(256)) ----------
def owner_proof_token(doc_id: str, share1_bytes: bytes) -> str:
    return hashlib.sha256(f"PRIVORA-OWNER-PROOF-v3|{doc_id}|".encode("utf-8") + share1_bytes).hexdigest()


def owner_proof_hash(token_hex: str) -> str:
    return hashlib.sha256(f"PRIVORA-OWNER-HASH-v3|{token_hex}".encode("utf-8")).hexdigest()


def share_commitment(doc_id: str, x: int, value: bytes) -> str:
    return hashlib.sha256(f"PRIVORA-VSS-SHARE-v2|{doc_id}|{x}|".encode("utf-8") + value).hexdigest()


def dek_commitment(doc_id: str, dek: bytes) -> str:
    return hmac.new(dek, f"PRIVORA-VSS-DEK-v2|{doc_id}".encode("utf-8"), hashlib.sha256).hexdigest()


def verify_share_commitment(doc_id: str, share: dict, commitments: dict[str, str]) -> bool:
    expected = commitments.get(str(share["x"]))
    if not expected:
        return False
    actual = share_commitment(doc_id, share["x"], share["value"])
    return hmac.compare_digest(actual, expected)


def split_secret(secret: bytes, total: int = 5, threshold: int = 3) -> list[dict]:
    if not secret:
        raise ValueError("Secret kosong.")
    if not (2 <= threshold <= total <= 255):
        raise ValueError("Parameter tidak valid.")
    out = [bytearray(len(secret)) for _ in range(total)]
    for pos, byte in enumerate(secret):
        coeffs = [byte] + list(secrets.token_bytes(threshold - 1))
        for x in range(1, total + 1):
            y = 0
            for c in reversed(coeffs):
                y = _mul(y, x) ^ c
            out[x - 1][pos] = y
    return [{"x": i + 1, "value": bytes(v)} for i, v in enumerate(out)]


def split_secret_verifiable(secret: bytes, doc_id: str, total: int = 5, threshold: int = 3) -> dict:
    shares = split_secret(secret, total=total, threshold=threshold)
    commitments = {str(s["x"]): share_commitment(doc_id, s["x"], s["value"]) for s in shares}
    return {
        "shares": shares,
        "commitments": commitments,
        "dek_check": dek_commitment(doc_id, secret),
        "threshold": threshold,
        "total": total,
    }


def _lagrange_zero(chosen: list[tuple[int, bytes]]) -> bytes:
    sizes = {len(v) for _, v in chosen}
    if len(sizes) != 1:
        raise ValueError("Panjang share tidak konsisten.")
    size = sizes.pop()
    weights: list[int] = []
    for i, (xi, _) in enumerate(chosen):
        num = den = 1
        for j, (xj, _) in enumerate(chosen):
            if i != j:
                num = _mul(num, xj)
                den = _mul(den, xi ^ xj)
        weights.append(_mul(num, _inv(den)))

    result = bytearray(size)
    for pos in range(size):
        acc = 0
        for (_, vi), w in zip(chosen, weights):
            acc ^= _mul(vi[pos], w)
        result[pos] = acc
    return bytes(result)


def combine_shares(shares: list[dict], threshold: int = 3) -> bytes:
    uniq: dict[int, bytes] = {}
    for s in shares:
        if s["x"] in uniq and uniq[s["x"]] != s["value"]:
            raise ValueError(f"Konflik dua nilai berbeda untuk share #{s['x']}.")
        uniq[s["x"]] = s["value"]
    if len(uniq) < threshold:
        raise ValueError(f"Butuh minimal {threshold} share berbeda (tersedia {len(uniq)}).")
    return _lagrange_zero(list(uniq.items())[:threshold])


def combine_shares_verifiable(
    shares: list[dict],
    threshold: int = 3,
    doc_id: str = "",
    commitments: dict[str, str] | None = None,
    dek_check: str | None = None,
) -> tuple[bytes, list[int]]:
    uniq: dict[int, bytes] = {}
    rejected: list[int] = []

    for s in shares:
        x = s["x"]
        if commitments and not verify_share_commitment(doc_id, s, commitments):
            if x not in rejected:
                rejected.append(x)
            continue
        if x in uniq and uniq[x] != s["value"]:
            raise ValueError(f"Konflik dua nilai berbeda untuk share #{x}.")
        uniq[x] = s["value"]

    if len(uniq) < threshold:
        if rejected:
            bad = ", ".join(f"#{x}" for x in rejected)
            raise ValueError(f"Share {bad} gagal verifikasi integritas (rusak/termanipulasi); tersisa {len(uniq)} share valid (butuh {threshold}).")
        raise ValueError(f"Butuh {threshold} share valid berbeda (tersedia {len(uniq)}).")

    items = list(uniq.items())
    for combo in itertools.combinations(items, threshold):
        cand = _lagrange_zero(list(combo))
        if dek_check is None or hmac.compare_digest(dek_commitment(doc_id, cand), dek_check):
            return cand, rejected

    raise ValueError("Rekonstruksi gagal: komitmen kunci DEK tidak cocok (share tidak konsisten).")


# ---------- Format share dengan checksum integritas ----------
def _share_checksum(doc_prefix: str, x: int, payload_b64: str) -> str:
    digest = hashlib.sha256(f"PRV2-CHK|{doc_prefix}|{x}|{payload_b64}".encode("ascii")).digest()
    return _u64e(digest[:4])


def encode_share(doc_id: str, share: dict) -> str:
    doc_prefix = doc_id[:8]
    raw = _u64e(share["value"])
    chk = _share_checksum(doc_prefix, share["x"], raw)
    return f"PRV2.{doc_prefix}.{share['x']}.{raw}.{chk}"


def decode_share(text: str, doc_id: str) -> dict:
    parts = text.strip().split(".")
    if len(parts) == 5 and parts[0] == "PRV2":
        _, doc_prefix, x_s, raw, chk = parts
        if doc_prefix != doc_id[:8]:
            raise ValueError("Share ini bukan milik dokumen tersebut.")
        try:
            x = int(x_s)
            value = _u64d(raw)
        except Exception as exc:
            raise ValueError("Isi share rusak.") from exc
        if not hmac.compare_digest(chk, _share_checksum(doc_prefix, x, raw)):
            raise ValueError(f"Checksum share #{x_s} tidak valid (salah ketik atau terpotong).")
        if not 1 <= x <= 255 or not value:
            raise ValueError("Isi share tidak valid.")
        return {"x": x, "value": value}

    if len(parts) == 4 and parts[0] == "PRV1":
        if parts[1] != doc_id[:8]:
            raise ValueError("Share ini bukan milik dokumen tersebut.")
        try:
            x = int(parts[2])
            value = _u64d(parts[3])
        except Exception as exc:
            raise ValueError("Isi share rusak.") from exc
        if not 1 <= x <= 255 or not value:
            raise ValueError("Isi share tidak valid.")
        return {"x": x, "value": value}

    raise ValueError("Format share tidak dikenali.")


# ---------- Pembungkusan share per kustodian ----------
def wrap_server_share(doc_id: str, share: dict) -> dict:
    blob = encrypt(server_share_key(), share["value"], f"share-server-v2:{doc_id}:{share['x']}".encode("utf-8"))
    return {"x": share["x"], "custodian": "server", **blob}


def unwrap_server_share(doc_id: str, blob: dict) -> dict:
    if blob.get("custodian") == "server":
        value = decrypt(server_share_key(), blob, f"share-server-v2:{doc_id}:{blob['x']}".encode("utf-8"))
    else:
        value = decrypt(settings.MASTER_KEY, blob, f"share:{doc_id}:{blob['x']}".encode("utf-8"))
    return {"x": blob["x"], "value": value}


def wrap_escrow_a_share(doc_id: str, share: dict) -> dict:
    blob = encrypt(escrow_vault_key(), share["value"], f"share-escrow-a-v2:{doc_id}:{share['x']}".encode("utf-8"))
    return {"x": share["x"], "custodian": "escrow_key", **blob}


def unwrap_escrow_a_share(doc_id: str, blob: dict) -> dict:
    if blob.get("custodian") == "escrow_key":
        value = decrypt(escrow_vault_key(), blob, f"share-escrow-a-v2:{doc_id}:{blob['x']}".encode("utf-8"))
    elif "custodian" not in blob:
        value = decrypt(settings.MASTER_KEY, blob, f"share:{doc_id}:{blob['x']}".encode("utf-8"))
    else:
        raise ValueError("Kustodian share bukan escrow_key.")
    return {"x": blob["x"], "value": value}


def wrap_escrow_b_share(doc_id: str, share: dict, admin_escrow_pubkey: str) -> dict:
    blob = seal_for_pubkey(admin_escrow_pubkey, share["value"], f"share-escrow-b-v2:{doc_id}:{share['x']}".encode("utf-8"))
    return {"x": share["x"], "custodian": "admin_x25519", **blob}


def unwrap_escrow_b_share(doc_id: str, blob: dict, admin_escrow_privkey: bytes) -> dict:
    value = open_with_privkey(admin_escrow_privkey, blob, f"share-escrow-b-v2:{doc_id}:{blob['x']}".encode("utf-8"))
    return {"x": blob["x"], "value": value}


def wrap_recovery_grant(req_id: str, doc_id: str, user_id: str, share: dict, expires_iso: str) -> str:
    aad = f"PRIVORA-GRANT-v2:{req_id}:{doc_id}:{user_id}:{expires_iso}".encode("utf-8")
    return json.dumps({"x": share["x"], **encrypt(grant_key(), share["value"], aad)})


def unwrap_recovery_grant(req_id: str, doc_id: str, user_id: str, grant_json: str, expires_iso: str) -> dict:
    obj = json.loads(grant_json)
    aad = f"PRIVORA-GRANT-v2:{req_id}:{doc_id}:{user_id}:{expires_iso}".encode("utf-8")
    return {"x": obj["x"], "value": decrypt(grant_key(), obj, aad)}


def sign_interservice(method: str, path: str, body: bytes, ts: str) -> str:
    msg = f"{ts}|{method.upper()}|{path}|".encode("utf-8") + body
    return hmac.new(settings.INTERSERVICE_HMAC_KEY, msg, hashlib.sha256).hexdigest()


def verify_interservice(sig: str, method: str, path: str, body: bytes, ts: str) -> bool:
    expected = sign_interservice(method, path, body, ts)
    return hmac.compare_digest(sig, expected)


def wrap_share(doc_id: str, share: dict) -> dict:
    return wrap_server_share(doc_id, share)


def unwrap_share(doc_id: str, blob: dict) -> dict:
    return unwrap_server_share(doc_id, blob)
