from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import secrets
from typing import Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Security
from pydantic import BaseModel, Field

from app.api.events import verify_api_key
from app.db.persistence import safe_log_audit
from app.db.pool import execute, query_one, query_all, to_json

router = APIRouter(prefix="/auth", tags=["Authentication & RBAC"])


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=2**14, r=8, p=1)
    return f"scrypt${salt}${dk.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt, expected = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        dk = hashlib.scrypt(password.encode("utf-8"), salt=salt.encode("utf-8"), n=2**14, r=8, p=1)
        return hmac.compare_digest(dk.hex(), expected)
    except Exception:
        return False


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _extract_bearer(authorization: Optional[str]) -> str:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="Missing Bearer session token")
    return authorization.split(" ", 1)[1].strip()


def get_current_account(authorization: Optional[str] = Header(default=None)) -> dict:
    token = _extract_bearer(authorization)
    token_hash = _hash_token(token)
    row = query_one(
        """
        SELECT a.id, a.email, a.full_name, a.role, a.department, a.is_active,
               s.id AS session_id, s.expires_at, s.revoked_at
        FROM public.auth_sessions s
        JOIN public.auth_accounts a ON a.id = s.account_id
        WHERE s.token_hash = %s
        """,
        (token_hash,),
    )
    if not row or row["revoked_at"] is not None or not row["is_active"]:
        raise HTTPException(status_code=401, detail="Invalid or revoked session token")
    if row["expires_at"] < datetime.now(timezone.utc):
        raise HTTPException(status_code=401, detail="Session token expired")
    return row


class RegisterRequest(BaseModel):
    email: str = Field(..., min_length=3, max_length=255)
    password: str = Field(..., min_length=8, max_length=256)
    full_name: Optional[str] = None
    role: str = "ANALYST"
    department: Optional[str] = None


class LoginRequest(BaseModel):
    email: str
    password: str


class ApiKeyCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    scopes: list[str] = ["*"]
    expires_in_days: Optional[int] = None


@router.post("/register", status_code=201)
def register(payload: RegisterRequest, request: Request):
    email = payload.email.strip().lower()
    existing = query_one("SELECT id FROM public.auth_accounts WHERE email = %s", (email,))
    if existing:
        raise HTTPException(status_code=409, detail="Account with this email already exists")

    pw_hash = _hash_password(payload.password)
    account = query_one(
        """
        INSERT INTO public.auth_accounts (email, full_name, password_hash, role, department)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id, email, full_name, role, department, is_active, created_at
        """,
        (email, payload.full_name, pw_hash, payload.role.upper(), payload.department),
    )
    safe_log_audit(
        actor=email,
        action="CREATE",
        resource_type="auth_account",
        resource_id=str(account["id"]),
        details={"role": account["role"]},
        ip_address=request.client.host if request.client else None,
    )
    return account


@router.post("/login")
def login(payload: LoginRequest, request: Request):
    email = payload.email.strip().lower()
    account = query_one(
        """
        SELECT id, email, full_name, password_hash, role, department, is_active
        FROM public.auth_accounts
        WHERE email = %s
        """,
        (email,),
    )
    if not account or not account["is_active"] or not _verify_password(payload.password, account["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password")

    raw_token = secrets.token_urlsafe(32)
    expires_at = datetime.now(timezone.utc) + timedelta(hours=24)
    execute(
        """
        INSERT INTO public.auth_sessions (account_id, token_hash, user_agent, ip_address, expires_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (
            account["id"],
            _hash_token(raw_token),
            request.headers.get("user-agent"),
            request.client.host if request.client else None,
            expires_at,
        ),
    )
    execute("UPDATE public.auth_accounts SET last_login_at = now() WHERE id = %s", (account["id"],))
    safe_log_audit(
        actor=email,
        action="LOGIN",
        resource_type="auth_session",
        resource_id=str(account["id"]),
        ip_address=request.client.host if request.client else None,
    )
    return {
        "access_token": raw_token,
        "token_type": "bearer",
        "expires_at": expires_at.isoformat(),
        "user": {
            "id": account["id"],
            "email": account["email"],
            "full_name": account["full_name"],
            "role": account["role"],
            "department": account["department"],
        },
    }


@router.post("/logout")
def logout(authorization: Optional[str] = Header(default=None)):
    token = _extract_bearer(authorization)
    execute(
        "UPDATE public.auth_sessions SET revoked_at = now() WHERE token_hash = %s",
        (_hash_token(token),),
    )
    return {"status": "logged_out"}


@router.get("/me")
def me(account: dict = Depends(get_current_account)):
    return {
        "id": account["id"],
        "email": account["email"],
        "full_name": account["full_name"],
        "role": account["role"],
        "department": account["department"],
    }


@router.get("/api-keys")
def list_api_keys(_: str = Security(verify_api_key)):
    return query_all(
        """
        SELECT id, account_id, name, key_prefix, scopes, is_active, last_used_at, expires_at, created_at
        FROM public.auth_api_keys
        ORDER BY created_at DESC
        """
    )


@router.post("/api-keys", status_code=201)
def create_api_key(payload: ApiKeyCreateRequest, _: str = Security(verify_api_key)):
    raw_key = f"aep_{secrets.token_urlsafe(24)}"
    key_prefix = raw_key[:12]
    key_hash = hashlib.sha256(raw_key.encode("utf-8")).hexdigest()
    expires_at = (
        datetime.now(timezone.utc) + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days
        else None
    )
    row = query_one(
        """
        INSERT INTO public.auth_api_keys (name, key_prefix, key_hash, scopes, expires_at)
        VALUES (%s, %s, %s, %s, %s)
        RETURNING id, name, key_prefix, scopes, is_active, expires_at, created_at
        """,
        (payload.name, key_prefix, key_hash, to_json(payload.scopes), expires_at),
    )
    row["api_key"] = raw_key  # Returned once at creation time
    return row


@router.delete("/api-keys/{key_id}")
def delete_api_key(key_id: int, _: str = Security(verify_api_key)):
    deleted = execute("DELETE FROM public.auth_api_keys WHERE id = %s", (key_id,))
    if not deleted:
        raise HTTPException(status_code=404, detail="API key not found")
    return {"status": "deleted", "id": key_id}
