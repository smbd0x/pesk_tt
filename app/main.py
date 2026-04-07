import os
from contextlib import asynccontextmanager

from fastapi import FastAPI

from app.database import Base, engine
from app.redis_client import close_redis, init_redis
from app.routers.auth_router import router as auth_router
from app.routers.content_router import router as content_router


@asynccontextmanager
async def lifespan(app: FastAPI):
    os.makedirs("data", exist_ok=True)
    Base.metadata.create_all(bind=engine)
    await init_redis()
    yield
    await close_redis()


app = FastAPI(
    title="Auth System — JWT + Redis",
    description=(
        "Система аутентификации и авторизации с JWT-токенами, "
        "белым/чёрным списком на Redis и ролевым доступом к контенту."
    ),
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(auth_router)
app.include_router(content_router)


@app.get("/", tags=["Health"])
async def root():
    return {"status": "ok", "docs": "/docs"}


@app.get("/health", tags=["Health"])
async def health():
    return {"status": "ok"}
