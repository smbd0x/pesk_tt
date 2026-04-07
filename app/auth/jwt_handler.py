import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional

from jose import jwt

from app.config import settings

_ACCESS = "access"
_REFRESH = "refresh"


def _now() -> datetime:
    return datetime.now(timezone.utc)


def create_access_token(user_id: int, role: str) -> tuple[str, str]:
    """Return (encoded_jwt, jti). Short-lived access token."""
    jti = str(uuid.uuid4())
    expire = _now() + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    payload = {
        "sub": str(user_id),
        "role": role,
        "jti": jti,
        "type": _ACCESS,
        "exp": expire,
        "iat": _now(),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM), jti


def create_refresh_token(user_id: int) -> tuple[str, str]:
    """Return (encoded_jwt, jti). Long-lived refresh token."""
    jti = str(uuid.uuid4())
    expire = _now() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS)
    payload = {
        "sub": str(user_id),
        "jti": jti,
        "type": _REFRESH,
        "exp": expire,
        "iat": _now(),
    }
    return jwt.encode(payload, settings.SECRET_KEY, algorithm=settings.ALGORITHM), jti


def decode_token(token: str) -> dict:
    """Decode and verify signature + expiry. Raises jose.JWTError on failure."""
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
