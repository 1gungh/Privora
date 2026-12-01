"""Konfigurasi PRIVORA AI v2.2 (Arsitektur 5-of-5 Terdistribusi)."""
import base64
import hashlib
import os
import secrets
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"
VAULT_DIR = Path(os.environ.get("PRIVORA_VAULT_DIR", str(BASE_DIR / "vaults")))


def _ensure_dev_env() -> None:
    """Buat .env berisi rahasia independen pada run pertama (hanya development)."""
    if os.environ.get("PRIVORA_ENV", "development") == "production":
        return
    existing = ENV_FILE.read_text(encoding="utf-8") if ENV_FILE.exists() else ""
    have = {line.split("=", 1)[0].strip() for line in existing.splitlines() if "=" in line and not line.startswith("#")} | set(os.environ)
    additions = []
    for key_name in ("MASTER_KEY", "ESCROW_KEY", "CUSTODIAN_LEGAL_KEY", "CUSTODIAN_DPO_KEY", "CUSTODIAN_AUDIT_KEY", "INTERSERVICE_HMAC_KEY"):
        if key_name not in have:
            additions.append(f"{key_name}=" + base64.b64encode(secrets.token_bytes(32)).decode())
    if "JWT_SECRET" not in have:
        additions.append("JWT_SECRET=" + secrets.token_urlsafe(48))
    if "ADMIN_PASSWORD" not in have:
        pw = secrets.token_urlsafe(12)
        additions.append("ADMIN_EMAIL=admin@privora.local")
        additions.append("ADMIN_PASSWORD=" + pw)
        print(f"\n[PRIVORA] Akun admin dibuat otomatis -> admin@privora.local / {pw}  (tersimpan di backend/.env)\n")
    if additions:
        with ENV_FILE.open("a", encoding="utf-8") as fh:
            if existing and not existing.endswith("\n"):
                fh.write("\n")
            fh.write("\n".join(additions) + "\n")


_ensure_dev_env()
load_dotenv(ENV_FILE)


def _req(name: str) -> str:
    value = os.environ.get(name, "")
    if not value:
        raise RuntimeError(f"Variabel lingkungan {name} wajib diisi (lihat .env.example).")
    return value


def _key_or_dev(name: str, salt_tag: bytes, master: bytes) -> bytes:
    raw = os.environ.get(name, "")
    if raw:
        val = base64.b64decode(raw)
        if len(val) != 32:
            raise RuntimeError(f"{name} harus 32 byte (base64).")
        return val
    if os.environ.get("PRIVORA_ENV", "development") == "production":
        raise RuntimeError(f"Variabel lingkungan {name} wajib diisi di production (independen).")
    return hashlib.sha256(b"privora-dev-node|" + salt_tag + b"|" + master).digest()


class Settings:
    ENV = os.environ.get("PRIVORA_ENV", "development")
    PRODUCTION = ENV == "production"
    DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{BASE_DIR / 'privora.db'}")
    VAULT_DIR = VAULT_DIR
    MASTER_KEY = base64.b64decode(_req("MASTER_KEY"))
    ESCROW_KEY = _key_or_dev("ESCROW_KEY", b"escrow", MASTER_KEY)
    CUSTODIAN_KEYS = {
        "legal": _key_or_dev("CUSTODIAN_LEGAL_KEY", b"legal", MASTER_KEY),
        "dpo": _key_or_dev("CUSTODIAN_DPO_KEY", b"dpo", MASTER_KEY),
        "audit": _key_or_dev("CUSTODIAN_AUDIT_KEY", b"audit", MASTER_KEY),
    }
    INTERSERVICE_HMAC_KEY = _key_or_dev("INTERSERVICE_HMAC_KEY", b"hmac", MASTER_KEY)
    CUSTODIAN_URLS = {
        "legal": os.environ.get("CUSTODIAN_LEGAL_URL", "").strip().rstrip("/"),
        "dpo": os.environ.get("CUSTODIAN_DPO_URL", "").strip().rstrip("/"),
        "audit": os.environ.get("CUSTODIAN_AUDIT_URL", "").strip().rstrip("/"),
    }
    CUSTODIAN_STRICT_HTTP = os.environ.get("CUSTODIAN_STRICT_HTTP", "0") == "1"

    JWT_SECRET = _req("JWT_SECRET")
    ADMIN_EMAIL = os.environ.get("ADMIN_EMAIL", "admin@privora.local").lower()
    ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "")
    MAX_UPLOAD_BYTES = int(os.environ.get("MAX_UPLOAD_MB", "10")) * 1024 * 1024
    MAX_CHARS = 300_000
    SESSION_HOURS = int(os.environ.get("SESSION_HOURS", "8"))
    SOURCE_TTL_MINUTES = int(os.environ.get("SOURCE_TTL_MINUTES", "60"))
    RECOVERY_VALID_HOURS = 24
    COOKIE_NAME = "privora_session"
    ESCROW_COOKIE_NAME = "privora_escrow"
    SECRET_SHARING_TOTAL = 5
    SECRET_SHARING_THRESHOLD = 3


settings = Settings()
if len(settings.MASTER_KEY) != 32:
    raise RuntimeError("MASTER_KEY harus 32 byte (base64).")
if len({settings.MASTER_KEY, *settings.CUSTODIAN_KEYS.values()}) != 4:
    raise RuntimeError("Kunci MASTER_KEY dan seluruh kunci Kustodian (legal, dpo, audit) harus berbeda.")
