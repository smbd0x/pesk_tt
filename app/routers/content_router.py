"""
Роутер контента.

Выбор способа взаимодействия: REST API с Bearer-аутентификацией.

Обоснование:
- Архитектура предполагает два независимых сервиса (Auth и Content).
  Tокен передаётся в заголовке Authorization при каждом запросе, поэтому Content-сервис
  валидирует его локально, без обращения к Auth-сервису.

Распределение контента по ролям:
  admin — общий контент  +  контент только для admin  (отчёты, управление)
  user  — общий контент  +  контент только для user   (личный кабинет, материалы)
"""

from fastapi import APIRouter, Depends

from app.auth.dependencies import get_current_user, require_role
from app.models import User, UserRole

router = APIRouter(prefix="/content", tags=["Content"])

# ---------------------------------------------------------------------------
# Демо-контент
# ---------------------------------------------------------------------------

_SHARED = [
    {"id": 1, "title": "Общие новости", "body": "Эта статья видна всем авторизованным пользователям."},
    {"id": 2, "title": "Правила платформы", "body": "Общие правила, применимые к любой роли."},
]

_ADMIN_ONLY = [
    {"id": 101, "title": "Системный отчёт", "body": "Статистика и метрики — только для администраторов."},
    {"id": 102, "title": "Управление пользователями", "body": "Список аккаунтов и управление ролями."},
]

_USER_ONLY = [
    {"id": 201, "title": "Личный кабинет", "body": "Персональная страница пользователя."},
    {"id": 202, "title": "Мои материалы", "body": "Документы и файлы, загруженные пользователем."},
]


# ---------------------------------------------------------------------------
# Эндпоинты
# ---------------------------------------------------------------------------


@router.get("/shared", summary="Общий контент (обе роли)")
async def get_shared(current_user: User = Depends(get_current_user)):
    """Доступен любому аутентифицированному пользователю."""
    return {"role": current_user.role, "items": _SHARED}


@router.get("/admin-only", summary="Контент только для admin")
async def get_admin_only(current_user: User = Depends(require_role(UserRole.admin))):
    """Доступен только пользователям с ролью `admin`."""
    return {"role": current_user.role, "items": _ADMIN_ONLY}


@router.get("/user-only", summary="Контент только для user")
async def get_user_only(current_user: User = Depends(require_role(UserRole.user))):
    """Доступен только пользователям с ролью `user`."""
    return {"role": current_user.role, "items": _USER_ONLY}


@router.get("/my-feed", summary="Персональная лента (общий + ролевой контент)")
async def get_my_feed(current_user: User = Depends(get_current_user)):
    """
    Возвращает объединённый контент:
    - shared (одинаков для всех)
    - role_specific (зависит от роли)
    """
    role_content = _ADMIN_ONLY if current_user.role == UserRole.admin else _USER_ONLY
    return {
        "user": current_user.username,
        "role": current_user.role,
        "shared": _SHARED,
        "role_specific": role_content,
    }
