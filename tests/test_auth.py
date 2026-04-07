"""
Тесты аутентификации и авторизации.

Покрываемые сценарии:
- Регистрация: успех, дубль username, дубль email, роль admin
- Логин: успех, неверный пароль, несуществующий пользователь
- Refresh: успех + ротация, повторное использование, неверный тип токена
- Logout: токен добавляется в blacklist, /logout-all чистит все сессии
- /me: возвращает данные текущего пользователя, 401 на невалидный токен
"""

import pytest
from tests.conftest import auth_header




class TestRegister:
    async def test_success(self, client, user_payload):
        resp = await client.post("/auth/register", json=user_payload)
        assert resp.status_code == 201
        data = resp.json()
        assert data["username"] == user_payload["username"]
        assert data["email"] == user_payload["email"]
        assert data["role"] == "user"
        assert "hashed_password" not in data

    async def test_default_role_is_user(self, client, user_payload):
        resp = await client.post("/auth/register", json=user_payload)
        assert resp.json()["role"] == "user"

    async def test_admin_role(self, client, admin_payload):
        resp = await client.post("/auth/register", json=admin_payload)
        assert resp.status_code == 201
        assert resp.json()["role"] == "admin"

    async def test_duplicate_username(self, client, user_payload):
        await client.post("/auth/register", json=user_payload)
        resp = await client.post("/auth/register", json=user_payload)
        assert resp.status_code == 400
        assert "username" in resp.json()["detail"].lower()

    async def test_duplicate_email(self, client, user_payload):
        await client.post("/auth/register", json=user_payload)
        other = {**user_payload, "username": "other_user"}
        resp = await client.post("/auth/register", json=other)
        assert resp.status_code == 400
        assert "email" in resp.json()["detail"].lower()




class TestLogin:
    async def test_success_returns_both_tokens(self, client, user_payload):
        await client.post("/auth/register", json=user_payload)
        resp = await client.post(
            "/auth/login",
            json={"username": user_payload["username"], "password": user_payload["password"]},
        )
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    async def test_wrong_password(self, client, user_payload):
        await client.post("/auth/register", json=user_payload)
        resp = await client.post(
            "/auth/login",
            json={"username": user_payload["username"], "password": "WrongPassword"},
        )
        assert resp.status_code == 401

    async def test_nonexistent_user(self, client):
        resp = await client.post(
            "/auth/login",
            json={"username": "ghost", "password": "any"},
        )
        assert resp.status_code == 401

    async def test_multiple_logins_create_separate_sessions(self, client, user_payload, fake_redis):
        await client.post("/auth/register", json=user_payload)
        creds = {"username": user_payload["username"], "password": user_payload["password"]}
        await client.post("/auth/login", json=creds)
        await client.post("/auth/login", json=creds)
        # В whitelist должно быть 2 ключа refresh-токена
        keys = await fake_redis.keys("whitelist:*")
        assert len(keys) == 2




class TestRefresh:
    async def test_success_issues_new_tokens(self, client, user_tokens):
        resp = await client.post("/auth/refresh", headers=auth_header(user_tokens["refresh_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert "access_token" in data
        assert "refresh_token" in data
        # Новые токены отличаются от старых
        assert data["access_token"] != user_tokens["access_token"]
        assert data["refresh_token"] != user_tokens["refresh_token"]

    async def test_old_refresh_token_invalidated_after_rotation(self, client, user_tokens):
        """После ротации старый refresh-токен нельзя использовать снова."""
        await client.post("/auth/refresh", headers=auth_header(user_tokens["refresh_token"]))
        # Ещё раз тот же (уже ротированный) токен
        resp = await client.post("/auth/refresh", headers=auth_header(user_tokens["refresh_token"]))
        assert resp.status_code == 401

    async def test_reuse_detection_invalidates_all_sessions(self, client, user_payload, fake_redis):
        """
        Повторное использование ротированного refresh-токена — признак кражи.
        Все сессии пользователя должны быть уничтожены.
        """
        await client.post("/auth/register", json=user_payload)
        creds = {"username": user_payload["username"], "password": user_payload["password"]}

        # Сессия 1
        tokens1 = (await client.post("/auth/login", json=creds)).json()
        # Сессия 2 (параллельная)
        tokens2 = (await client.post("/auth/login", json=creds)).json()

        # Ротируем сессию 1
        await client.post("/auth/refresh", headers=auth_header(tokens1["refresh_token"]))

        # Предъявляем старый (уже ротированный) токен → детект кражи
        resp = await client.post("/auth/refresh", headers=auth_header(tokens1["refresh_token"]))
        assert resp.status_code == 401
        assert "reuse" in resp.json()["detail"].lower()

        # Все сессии аннулированы: токен сессии 2 тоже не работает
        resp2 = await client.post("/auth/refresh", headers=auth_header(tokens2["refresh_token"]))
        assert resp2.status_code == 401

    async def test_access_token_rejected_as_refresh(self, client, user_tokens):
        resp = await client.post("/auth/refresh", headers=auth_header(user_tokens["access_token"]))
        assert resp.status_code == 401

    async def test_invalid_token_rejected(self, client):
        resp = await client.post("/auth/refresh", headers=auth_header("not.a.token"))
        assert resp.status_code == 401




class TestLogout:
    async def test_logout_blacklists_access_token(self, client, user_tokens):
        access = user_tokens["access_token"]

        # До выхода токен работает
        assert (await client.get("/auth/me", headers=auth_header(access))).status_code == 200

        # Выход
        resp = await client.post("/auth/logout", headers=auth_header(access))
        assert resp.status_code == 200

        # После выхода токен в blacklist → 401
        resp = await client.get("/auth/me", headers=auth_header(access))
        assert resp.status_code == 401

    async def test_logout_all_revokes_all_sessions(self, client, user_payload):
        """
        После /logout-all refresh-токены всех сессий недействительны.
        """
        await client.post("/auth/register", json=user_payload)
        creds = {"username": user_payload["username"], "password": user_payload["password"]}

        tokens1 = (await client.post("/auth/login", json=creds)).json()
        tokens2 = (await client.post("/auth/login", json=creds)).json()

        # Выходим из сессии 1 (все сессии)
        resp = await client.post("/auth/logout-all", headers=auth_header(tokens1["access_token"]))
        assert resp.status_code == 200

        # Refresh из сессии 2 должен завершиться ошибкой
        resp = await client.post("/auth/refresh", headers=auth_header(tokens2["refresh_token"]))
        assert resp.status_code == 401

    async def test_logout_with_invalid_token(self, client):
        resp = await client.post("/auth/logout", headers=auth_header("garbage"))
        assert resp.status_code == 401




class TestMe:
    async def test_returns_current_user(self, client, user_tokens, user_payload):
        resp = await client.get("/auth/me", headers=auth_header(user_tokens["access_token"]))
        assert resp.status_code == 200
        data = resp.json()
        assert data["username"] == user_payload["username"]
        assert data["email"] == user_payload["email"]
        assert data["role"] == "user"
        assert "hashed_password" not in data

    async def test_no_token_returns_403(self, client):
        # HTTPBearer возвращает 403 при отсутствии заголовка
        resp = await client.get("/auth/me")
        assert resp.status_code == 403

    async def test_invalid_token_returns_401(self, client):
        resp = await client.get("/auth/me", headers=auth_header("invalid.jwt.token"))
        assert resp.status_code == 401

    async def test_refresh_token_rejected(self, client, user_tokens):
        # Refresh-токен не должен работать как access
        resp = await client.get("/auth/me", headers=auth_header(user_tokens["refresh_token"]))
        assert resp.status_code == 401
