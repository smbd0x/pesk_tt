from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from jose import JWTError
from passlib.context import CryptContext
from sqlalchemy.orm import Session

from app.auth.dependencies import get_current_user
from app.auth.jwt_handler import create_access_token, create_refresh_token, decode_token
from app.auth.service import TokenService
from app.config import settings
from app.database import get_db
from app.models import User, UserRole
from app.redis_client import get_redis
from app.schemas import MessageResponse, TokenResponse, UserCreate, UserLogin, UserOut

router = APIRouter(prefix="/auth", tags=["Authentication"])
_pwd = CryptContext(schemes=["bcrypt"], deprecated="auto")
_bearer = HTTPBearer()


@router.post("/register", response_model=UserOut, status_code=status.HTTP_201_CREATED)
async def register(payload: UserCreate, db: Session = Depends(get_db)) -> User:
    if db.query(User).filter(User.username == payload.username).first():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Username already taken")
    if db.query(User).filter(User.email == payload.email).first():
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Email already registered")

    user = User(
        username=payload.username,
        email=payload.email,
        hashed_password=_pwd.hash(payload.password),
        role=payload.role or UserRole.user,
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return user


@router.post("/login", response_model=TokenResponse)
async def login(
        credentials: UserLogin,
        db: Session = Depends(get_db),
        redis=Depends(get_redis),
) -> TokenResponse:
    user: User | None = db.query(User).filter(User.username == credentials.username).first()
    if user is None or not _pwd.verify(credentials.password, user.hashed_password):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid username or password")
    if not user.is_active:
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Account is disabled")

    access_token, _ = create_access_token(user.id, user.role)
    refresh_token, refresh_jti = create_refresh_token(user.id)

    svc = TokenService(redis)
    await svc.whitelist_add(user.id, refresh_jti, refresh_token, settings.REFRESH_TOKEN_EXPIRE_DAYS)

    return TokenResponse(access_token=access_token, refresh_token=refresh_token)


@router.post("/refresh", response_model=TokenResponse)
async def refresh(
        credentials: HTTPAuthorizationCredentials = Depends(_bearer),
        db: Session = Depends(get_db),
        redis=Depends(get_redis),
) -> TokenResponse:
    token = credentials.credentials
    svc = TokenService(redis)

    try:
        payload = decode_token(token)
    except JWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    if payload.get("type") != "refresh":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Not a refresh token")

    user_id = int(payload["sub"])
    jti: str = payload["jti"]

    if await svc.was_used(jti):
        await svc.whitelist_remove_all(user_id)
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Refresh token reuse detected — all sessions have been invalidated for security.",
        )

    if not await svc.whitelist_check(user_id, jti, token):
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token is invalid or expired")

    user: User | None = db.query(User).filter(User.id == user_id).first()
    if user is None or not user.is_active:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found or disabled")

    await svc.whitelist_remove(user_id, jti)
    await svc.mark_used(jti, settings.REFRESH_TOKEN_EXPIRE_DAYS)

    new_access, _ = create_access_token(user.id, user.role)
    new_refresh, new_jti = create_refresh_token(user.id)
    await svc.whitelist_add(user.id, new_jti, new_refresh, settings.REFRESH_TOKEN_EXPIRE_DAYS)

    return TokenResponse(access_token=new_access, refresh_token=new_refresh)


@router.post("/logout", response_model=MessageResponse)
async def logout(
        credentials: HTTPAuthorizationCredentials = Depends(_bearer),
        redis=Depends(get_redis),
) -> MessageResponse:
    token = credentials.credentials
    svc = TokenService(redis)

    try:
        payload = decode_token(token)
    except JWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token")

    jti: str = payload.get("jti", "")
    user_id_str: str = payload.get("sub", "")
    exp: int = payload.get("exp", 0)

    if jti and exp:
        remaining = int(exp - datetime.now(timezone.utc).timestamp())
        await svc.blacklist_add(jti, remaining)

    return MessageResponse(message="Logged out successfully")


@router.post("/logout-all", response_model=MessageResponse)
async def logout_all(
        current_user: User = Depends(get_current_user),
        credentials: HTTPAuthorizationCredentials = Depends(_bearer),
        redis=Depends(get_redis),
) -> MessageResponse:
    svc = TokenService(redis)

    try:
        payload = decode_token(credentials.credentials)
        jti = payload.get("jti", "")
        exp = payload.get("exp", 0)
        remaining = int(exp - datetime.now(timezone.utc).timestamp())
        await svc.blacklist_add(jti, remaining)
    except JWTError:
        pass

    await svc.whitelist_remove_all(current_user.id)

    return MessageResponse(message="All sessions terminated")


@router.get("/me", response_model=UserOut)
async def me(current_user: User = Depends(get_current_user)) -> User:
    return current_user
