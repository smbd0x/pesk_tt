from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from sqlalchemy.orm import Session

from app.auth.jwt_handler import decode_token
from app.auth.service import TokenService
from app.database import get_db
from app.models import User, UserRole
from app.redis_client import get_redis

_security = HTTPBearer()

_401 = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Could not validate credentials",
    headers={"WWW-Authenticate": "Bearer"},
)


async def get_current_user(
    credentials: HTTPAuthorizationCredentials = Depends(_security),
    db: Session = Depends(get_db),
    redis=Depends(get_redis),
) -> User:
    token = credentials.credentials

    try:
        payload = decode_token(token)
    except JWTError:
        raise _401

    if payload.get("type") != "access":
        raise _401

    jti: str | None = payload.get("jti")
    user_id: str | None = payload.get("sub")

    if not jti or not user_id:
        raise _401

    svc = TokenService(redis)
    if await svc.blacklist_check(jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token has been revoked",
        )

    user: User | None = db.query(User).filter(User.id == int(user_id)).first()
    if user is None or not user.is_active:
        raise _401

    return user


def require_role(*roles: UserRole):
    """Dependency factory — limits access to the specified roles."""

    async def _check(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in roles:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Access denied. Required role(s): {[r.value for r in roles]}",
            )
        return current_user

    return _check
