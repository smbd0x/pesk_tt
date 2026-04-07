"""
Общие фикстуры для тестов.

Стратегия изоляции:
- БД: SQLite in-memory, создаётся заново на каждый тест
- Redis: FakeAsyncRedis (fakeredis) — in-memory
- HTTP-клиент: httpx.AsyncClient с ASGITransport
- Зависимости FastAPI (get_db, get_redis) подменяются через dependency_overrides
"""

import pytest
import pytest_asyncio
from fakeredis import FakeAsyncRedis
from httpx import ASGITransport, AsyncClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.database import Base, get_db
from app.main import app
from app.redis_client import get_redis



@pytest.fixture
def db():
    """Свежая in-memory SQLite БД на каждый тест."""
    engine = create_engine("sqlite:///:memory:", connect_args={"check_same_thread": False})
    Base.metadata.create_all(bind=engine)
    Session = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    session = Session()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest_asyncio.fixture
async def fake_redis():
    """In-memory Redis без реального сервера."""
    return FakeAsyncRedis(decode_responses=True)


@pytest_asyncio.fixture
async def client(db, fake_redis):
    """AsyncClient с подменёнными зависимостями."""

    def override_db():
        yield db

    async def override_redis():
        return fake_redis

    app.dependency_overrides[get_db] = override_db
    app.dependency_overrides[get_redis] = override_redis

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as ac:
        yield ac

    app.dependency_overrides.clear()


@pytest.fixture
def user_payload():
    return {"username": "testuser", "email": "test@example.com", "password": "TestPass123"}


@pytest.fixture
def admin_payload():
    return {
        "username": "adminuser",
        "email": "admin@example.com",
        "password": "AdminPass123",
        "role": "admin",
    }


@pytest_asyncio.fixture
async def user_tokens(client, user_payload):
    await client.post("/auth/register", json=user_payload)
    resp = await client.post(
        "/auth/login",
        json={"username": user_payload["username"], "password": user_payload["password"]},
    )
    return resp.json()


@pytest_asyncio.fixture
async def admin_tokens(client, admin_payload):
    await client.post("/auth/register", json=admin_payload)
    resp = await client.post(
        "/auth/login",
        json={"username": admin_payload["username"], "password": admin_payload["password"]},
    )
    return resp.json()



def auth_header(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
