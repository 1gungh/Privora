import re

from fastapi import APIRouter, Depends, HTTPException, Request, Response
import jwt
from sqlalchemy import select
from sqlalchemy.orm import Session

from .. import audit, crypto
from ..config import settings
from ..database import get_db
from ..models import User, new_id, now
from ..ratelimit import RateLimit
from ..schemas import LoginIn, RegisterIn
from ..security import DUMMY_HASH, create_token, current_user, hash_password, verify_password

router = APIRouter(prefix="/api/auth", tags=["auth"])
_login_rl, _register_rl, _guest_rl = RateLimit(10, 60), RateLimit(5, 60), RateLimit(30, 60)
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def public(u: User) -> dict:
    return {"id": u.id, "name": u.name, "email": u.email, "role": u.role, "is_guest": u.password_hash == "!guest!"}


def _set_cookie(response: Response, user: User, escrow_priv: bytes | None = None) -> None:
    response.set_cookie(settings.COOKIE_NAME, create_token(user), httponly=True, samesite="strict",
                        secure=settings.PRODUCTION, max_age=settings.SESSION_HOURS * 3600, path="/")
    if escrow_priv is not None:
        tok = crypto.seal_session_secret(escrow_priv, user.id)
        response.set_cookie(settings.ESCROW_COOKIE_NAME, tok, httponly=True, samesite="strict",
                            secure=settings.PRODUCTION, max_age=settings.SESSION_HOURS * 3600, path="/")
    else:
        response.delete_cookie(settings.ESCROW_COOKIE_NAME, path="/")


@router.post("/guest", dependencies=[Depends(_guest_rl)])
def guest(request: Request, response: Response, db: Session = Depends(get_db)):
    """Buat sesi tamu terisolasi secara otomatis agar aplikasi langsung dapat dipakai tanpa login."""
    token = request.cookies.get(settings.COOKIE_NAME)
    if token:
        try:
            payload = jwt.decode(token, settings.JWT_SECRET, algorithms=["HS256"])
            existing = db.get(User, payload["sub"])
            if existing and existing.is_active:
                return public(existing)
        except jwt.PyJWTError:
            pass

    uid = new_id()
    user = User(
        id=uid,
        email=f"tamu-{uid[:10]}@guest.privora.local",
        name=f"Tamu {uid[:4].upper()}",
        password_hash="!guest!",
        role="user",
        last_login_at=now(),
    )
    db.add(user)
    db.commit()
    audit.record(db, user, "auth.guest", "user", user.id)
    _set_cookie(response, user)
    return public(user)


@router.post("/register", dependencies=[Depends(_register_rl)])
def register(body: RegisterIn, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    if not _EMAIL.match(email):
        raise HTTPException(422, "Format email tidak valid.")
    if db.execute(select(User).where(User.email == email)).scalar_one_or_none():
        raise HTTPException(409, "Email sudah terdaftar.")
    uid = new_id()
    upub, upriv = crypto.generate_x25519_pair()
    upriv_buf = bytearray(upriv)
    try:
        user = User(
            id=uid,
            email=email,
            name=body.name.strip(),
            password_hash=hash_password(body.password),
            role="user",
            user_pubkey=upub,
            user_privkey_enc=crypto.wrap_secret_with_password(upriv, body.password, f"user:{uid}"),
            last_login_at=now(),
        )
    finally:
        crypto.zeroize(upriv_buf)
    db.add(user)
    db.commit()
    audit.record(db, user, "auth.register", "user", user.id)
    _set_cookie(response, user)
    return public(user)


@router.post("/login", dependencies=[Depends(_login_rl)])
def login(body: LoginIn, response: Response, db: Session = Depends(get_db)):
    email = body.email.strip().lower()
    user = db.execute(select(User).where(User.email == email)).scalar_one_or_none()
    ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)
    if not user or not ok or not user.is_active:
        audit.record(db, None, "auth.login_failed", "user", "", {"email_hash_prefix": email[:2] + "***"})
        raise HTTPException(401, "Email atau password salah, atau akun nonaktif.")

    if not user.user_pubkey or not user.user_privkey_enc:
        upub, upriv = crypto.generate_x25519_pair()
        upriv_buf = bytearray(upriv)
        try:
            user.user_pubkey = upub
            user.user_privkey_enc = crypto.wrap_secret_with_password(upriv, body.password, f"user:{user.id}")
        finally:
            crypto.zeroize(upriv_buf)

    escrow_priv_buf: bytearray | None = None
    if user.role == "admin":
        if user.admin_escrow_pending and user.user_privkey_enc:
            upriv = crypto.unwrap_secret_with_password(user.user_privkey_enc, body.password, f"user:{user.id}")
            upriv_buf = bytearray(upriv)
            try:
                import json
                escrow_priv = crypto.open_with_privkey(upriv, json.loads(user.admin_escrow_pending), f"promote:{user.id}".encode("utf-8"))
                user.admin_escrow_key_enc = crypto.wrap_secret_with_password(escrow_priv, body.password, f"escrow:{user.id}")
                user.admin_escrow_pending = None
                escrow_priv_buf = bytearray(escrow_priv)
            finally:
                crypto.zeroize(upriv_buf)
        elif user.admin_escrow_key_enc:
            escrow_priv = crypto.unwrap_secret_with_password(user.admin_escrow_key_enc, body.password, f"escrow:{user.id}")
            escrow_priv_buf = bytearray(escrow_priv)

    user.last_login_at = now()
    db.commit()
    audit.record(db, user, "auth.login", "user", user.id)
    try:
        _set_cookie(response, user, bytes(escrow_priv_buf) if escrow_priv_buf is not None else None)
    finally:
        crypto.zeroize(escrow_priv_buf)
    return public(user)


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie(settings.COOKIE_NAME, path="/")
    response.delete_cookie(settings.ESCROW_COOKIE_NAME, path="/")
    return {"ok": True}


@router.get("/me")
def me(user: User = Depends(current_user)):
    return public(user)
