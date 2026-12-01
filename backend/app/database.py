from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, sessionmaker

from .config import settings

connect_args = {"check_same_thread": False} if settings.DATABASE_URL.startswith("sqlite") else {}
engine = create_engine(settings.DATABASE_URL, connect_args=connect_args, future=True)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


def ensure_sqlite_columns() -> None:
    """Tambahkan kolom baru secara aman jika database SQLite lama sudah ada."""
    if not settings.DATABASE_URL.startswith("sqlite"):
        return
    migrations = {
        "users": [
            ("user_pubkey", "TEXT"),
            ("user_privkey_enc", "TEXT"),
            ("admin_escrow_key_enc", "TEXT"),
            ("admin_escrow_pending", "TEXT"),
        ],
        "documents": [
            ("owner_share_enc", "TEXT"),
            ("crypto_meta_json", "TEXT"),
        ],
        "recovery_requests": [
            ("grant_enc", "TEXT"),
        ],
    }
    with engine.begin() as conn:
        for table, cols in migrations.items():
            existing = {row[1] for row in conn.execute(text(f"PRAGMA table_info({table})")).fetchall()}
            for col, col_type in cols:
                if col not in existing:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {col_type}"))


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
