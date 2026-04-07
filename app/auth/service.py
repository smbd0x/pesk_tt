"""
Token management via Redis.

White list  — active refresh tokens (key: whitelist:{user_id}:{jti}, value: sha256(token)).
             TTL = remaining token lifetime.
             Allows fast "is this refresh token still valid?" checks and
             full session revocation per user.

Black list  — revoked access tokens (key: blacklist:{jti}, value: "1").
             TTL = remaining access token lifetime so the entry self-cleans.
             Access tokens are stateless JWTs, so we only need to track
             the ones that were explicitly revoked (logout / theft response).

Reuse store — already-rotated refresh tokens (key: refresh_used:{jti}, value: "1").
             If the same refresh token is presented again after rotation it means
             the old copy is replayed — possible theft. We invalidate ALL sessions
             for that user and return 401.
"""

import hashlib
from datetime import timedelta

from redis.asyncio import Redis

_WL = "whitelist"
_BL = "blacklist"
_RU = "refresh_used"


class TokenService:
    def __init__(self, redis: Redis) -> None:
        self.redis = redis

    async def whitelist_add(self, user_id: int, jti: str, token: str, ttl_days: int) -> None:
        key = f"{_WL}:{user_id}:{jti}"
        token_hash = _sha256(token)
        ttl = int(timedelta(days=ttl_days).total_seconds())
        await self.redis.setex(key, ttl, token_hash)

    async def whitelist_check(self, user_id: int, jti: str, token: str) -> bool:
        key = f"{_WL}:{user_id}:{jti}"
        stored = await self.redis.get(key)
        if stored is None:
            return False
        return stored == _sha256(token)

    async def whitelist_remove(self, user_id: int, jti: str) -> None:
        await self.redis.delete(f"{_WL}:{user_id}:{jti}")

    async def whitelist_remove_all(self, user_id: int) -> None:
        """Revoke every active session for a user (theft response)."""
        keys = await self.redis.keys(f"{_WL}:{user_id}:*")
        if keys:
            await self.redis.delete(*keys)

    async def blacklist_add(self, jti: str, ttl_seconds: int) -> None:
        if ttl_seconds > 0:
            await self.redis.setex(f"{_BL}:{jti}", ttl_seconds, "1")

    async def blacklist_check(self, jti: str) -> bool:
        return bool(await self.redis.exists(f"{_BL}:{jti}"))

    async def mark_used(self, jti: str, ttl_days: int) -> None:
        ttl = int(timedelta(days=ttl_days).total_seconds())
        await self.redis.setex(f"{_RU}:{jti}", ttl, "1")

    async def was_used(self, jti: str) -> bool:
        return bool(await self.redis.exists(f"{_RU}:{jti}"))


def _sha256(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()
