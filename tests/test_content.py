"""
Тесты ролевого доступа к контенту.

Покрываемые сценарии:
- /content/shared: доступен обеим ролям, закрыт без токена
- /content/admin-only: только admin, 403 для user
- /content/user-only: только user, 403 для admin
- /content/my-feed: возвращает shared + ролевой блок в зависимости от роли
- Использование отозванного (blacklisted) access-токена
"""

import pytest
from tests.conftest import auth_header



class TestSharedContent:
    async def test_user_can_access(self, client, user_tokens):
        resp = await client.get("/content/shared", headers=auth_header(user_tokens["access_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert len(data["items"]) > 0
        assert data["role"] == "user"

    async def test_admin_can_access(self, client, admin_tokens):
        resp = await client.get("/content/shared", headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 200
        assert resp.json()["role"] == "admin"

    async def test_unauthenticated_blocked(self, client):
        resp = await client.get("/content/shared")
        assert resp.status_code == 403


class TestAdminOnlyContent:
    async def test_admin_can_access(self, client, admin_tokens):
        resp = await client.get("/content/admin-only", headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert data["role"] == "admin"

    async def test_user_is_forbidden(self, client, user_tokens):
        resp = await client.get("/content/admin-only", headers=auth_header(user_tokens["access_token"]))
        assert resp.status_code == 403

    async def test_unauthenticated_blocked(self, client):
        resp = await client.get("/content/admin-only")
        assert resp.status_code == 403


class TestUserOnlyContent:
    async def test_user_can_access(self, client, user_tokens):
        resp = await client.get("/content/user-only", headers=auth_header(user_tokens["access_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert "items" in data
        assert data["role"] == "user"

    async def test_admin_is_forbidden(self, client, admin_tokens):
        resp = await client.get("/content/user-only", headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 403

    async def test_unauthenticated_blocked(self, client):
        resp = await client.get("/content/user-only")
        assert resp.status_code == 403


class TestMyFeed:
    async def test_user_receives_shared_and_user_content(self, client, user_tokens):
        resp = await client.get("/content/my-feed", headers=auth_header(user_tokens["access_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert data["role"] == "user"
        assert "shared" in data
        assert "role_specific" in data
        # Общий контент присутствует
        assert len(data["shared"]) > 0
        # Ролевой блок — user-only (id >= 200)
        assert all(item["id"] >= 200 for item in data["role_specific"])

    async def test_admin_receives_shared_and_admin_content(self, client, admin_tokens):
        resp = await client.get("/content/my-feed", headers=auth_header(admin_tokens["access_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert data["role"] == "admin"
        assert "shared" in data
        assert "role_specific" in data
        # Ролевой блок — admin-only (id >= 100, < 200)
        assert all(100 <= item["id"] < 200 for item in data["role_specific"])

    async def test_user_and_admin_get_same_shared_items(self, client, user_tokens, admin_tokens):
        user_feed = (
            await client.get("/content/my-feed", headers=auth_header(user_tokens["access_token"]))
        ).json()
        admin_feed = (
            await client.get("/content/my-feed", headers=auth_header(admin_tokens["access_token"]))
        ).json()
        # Общий контент идентичен для обеих ролей
        assert user_feed["shared"] == admin_feed["shared"]
        # Ролевой контент различается
        assert user_feed["role_specific"] != admin_feed["role_specific"]

    async def test_unauthenticated_blocked(self, client):
        resp = await client.get("/content/my-feed")
        assert resp.status_code == 403


class TestRevokedToken:
    async def test_blacklisted_token_denied_on_all_endpoints(self, client, user_tokens):
        access = user_tokens["access_token"]

        # Выходим — токен попадает в blacklist
        await client.post("/auth/logout", headers=auth_header(access))

        endpoints = [
            "/content/shared",
            "/content/user-only",
            "/content/my-feed",
            "/auth/me",
        ]
        for endpoint in endpoints:
            resp = await client.get(endpoint, headers=auth_header(access))
            assert resp.status_code == 401, f"Expected 401 on {endpoint} after logout"
