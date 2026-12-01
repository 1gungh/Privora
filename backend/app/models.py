import uuid
from datetime import datetime, timezone

from sqlalchemy import Boolean, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .database import Base


def now() -> datetime:
    return datetime.now(timezone.utc)


def new_id() -> str:
    return uuid.uuid4().hex


class SystemVault(Base):
    __tablename__ = "system_vault"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    escrow_pubkey: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class User(Base):
    __tablename__ = "users"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    email: Mapped[str] = mapped_column(String(254), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(120))
    password_hash: Mapped[str] = mapped_column(String(300))
    role: Mapped[str] = mapped_column(String(10), default="user")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    user_pubkey: Mapped[str | None] = mapped_column(Text, nullable=True)
    user_privkey_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    admin_escrow_key_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    admin_escrow_pending: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Document(Base):
    __tablename__ = "documents"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    filename: Mapped[str] = mapped_column(String(255))
    file_format: Mapped[str] = mapped_column(String(10))
    status: Mapped[str] = mapped_column(String(12), default="scanned")
    char_count: Mapped[int] = mapped_column(Integer, default=0)
    detections_json: Mapped[str] = mapped_column(Text, default="[]")
    source_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    redacted_text: Mapped[str | None] = mapped_column(Text, nullable=True)
    mapping_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    shares_server: Mapped[str | None] = mapped_column(Text, nullable=True)  # Share #2 (Internal Key Vault)
    shares_escrow: Mapped[str | None] = mapped_column(Text, nullable=True)  # Metadata kustodian jarak jauh (tanpa plaintext share #3..#5!)
    owner_share_enc: Mapped[str | None] = mapped_column(Text, nullable=True)  # Opsional cadangan Share #1 terenkripsi passphrase pemilik
    crypto_meta_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    placeholder_count: Mapped[int] = mapped_column(Integer, default=0)
    replaced_spans: Mapped[int] = mapped_column(Integer, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    protected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    user: Mapped[User] = relationship()


class RecoveryRequest(Base):
    __tablename__ = "recovery_requests"
    id: Mapped[str] = mapped_column(String(32), primary_key=True, default=new_id)
    document_id: Mapped[str] = mapped_column(ForeignKey("documents.id"), index=True)
    user_id: Mapped[str] = mapped_column(ForeignKey("users.id"), index=True)
    reason: Mapped[str] = mapped_column(String(500))
    status: Mapped[str] = mapped_column(String(10), default="pending")
    admin_note: Mapped[str] = mapped_column(String(500), default="")
    grant_enc: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    decided_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decided_by: Mapped[str | None] = mapped_column(String(32), nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    document: Mapped[Document] = relationship()
    user: Mapped[User] = relationship()


class AuditLog(Base):
    __tablename__ = "audit_logs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    ts: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    actor_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    actor_email: Mapped[str] = mapped_column(String(254), default="system")
    action: Mapped[str] = mapped_column(String(60), index=True)
    target_type: Mapped[str] = mapped_column(String(30), default="")
    target_id: Mapped[str] = mapped_column(String(40), default="")
    detail: Mapped[str] = mapped_column(Text, default="{}")
    prev_hash: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))


class CustomRule(Base):
    __tablename__ = "custom_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(80))
    pattern: Mapped[str] = mapped_column(String(300))
    risk: Mapped[str] = mapped_column(String(10), default="HIGH")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(254), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ClusterVaultShare(Base):
    """Stores ONLY Share #2 on Main Server (:8000) for optional 5-holder distributed cluster mode."""

    __tablename__ = "cluster_vault_shares"
    package_id: Mapped[str] = mapped_column(String(40), primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    share_x: Mapped[int] = mapped_column(Integer)
    threshold: Mapped[int] = mapped_column(Integer)
    total_shares: Mapped[int] = mapped_column(Integer)
    share_server_enc: Mapped[str] = mapped_column(Text)
    commitment: Mapped[str] = mapped_column(String(64))
    owner_proof_hash: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
