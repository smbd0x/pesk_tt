# Auth System — JWT + Redis + FastAPI

Система аутентификации и авторизации с JWT-токенами, белым/чёрным списком на Redis
и ролевым доступом к контенту.

---

## Быстрый старт

```bash
# Запуск через Docker Compose
docker compose up --build

# API доступен на http://localhost:8000
# Swagger UI: http://localhost:8000/docs
```

### Локальный запуск (без Docker)

```bash
python -m venv .venv
source .venv/bin/activate       # Windows: .venv\Scripts\activate
pip install -r requirements.txt

cp .env.example .env            # отредактируйте REDIS_URL под локальный Redis

uvicorn app.main:app --reload
```

---

## Тесты

Тесты не требуют запущенного Redis или отдельной БД —
используются `fakeredis` (in-memory) и SQLite `:memory:`.

### Запуск в Docker

```bash
# Сборка образа
docker compose -f docker-compose.test.yml build

# Запуск тестов (контейнер удаляется автоматически после завершения)
docker compose -f docker-compose.test.yml run --rm test
```

Код выхода соответствует результату: `0` — все прошли, `1` — есть упавшие.

---

## Структура проекта

```
pesk_tt/
├── app/
│   ├── main.py              # точка входа FastAPI
│   ├── config.py            # настройки (pydantic-settings)
│   ├── database.py          # SQLAlchemy engine + get_db
│   ├── models.py            # User, UserRole
│   ├── schemas.py           # Pydantic-схемы запросов/ответов
│   ├── redis_client.py      # пул соединений с Redis
│   ├── auth/
│   │   ├── jwt_handler.py   # создание и декодирование JWT
│   │   ├── service.py       # белый/чёрный список в Redis
│   │   └── dependencies.py  # FastAPI-зависимости (get_current_user, require_role)
│   └── routers/
│       ├── auth_router.py   # /auth/*
│       └── content_router.py# /content/*
├── tests/
│   ├── conftest.py          # фикстуры
│   ├── test_auth.py
│   └── test_content.py
├── Dockerfile
├── docker-compose.yml
├── requirements.txt
└── requirements-dev.txt     # + pytest, httpx, fakeredis
```

---

## API

### Аутентификация `/auth`

| Метод | Путь            | Описание                                   |
|-------|-----------------|--------------------------------------------|
| POST  | /auth/register  | Регистрация (поле `role`: `user`/`admin`)  |
| POST  | /auth/login     | Вход → access + refresh токены             |
| POST  | /auth/refresh   | Ротация токенов (refresh → новая пара)     |
| POST  | /auth/logout    | Выход (access → чёрный список)             |
| POST  | /auth/logout-all| Завершение всех сессий                     |
| GET   | /auth/me        | Информация о текущем пользователе          |

### Контент `/content`

| Метод | Путь               | Роли          | Описание                         |
|-------|--------------------|---------------|----------------------------------|
| GET   | /content/shared    | admin, user   | Общий контент                    |
| GET   | /content/admin-only| admin         | Контент только для администратора|
| GET   | /content/user-only | user          | Контент только для пользователя  |
| GET   | /content/my-feed   | admin, user   | Общий + ролевой контент          |

---

## Дополнительные задачи

### 1. Способ взаимодействия с контентом

**Выбор: REST API с Bearer-аутентификацией.**

**Обоснование:**
- Архитектура предполагает два независимых сервиса (Auth и Content). REST/HTTP —
  stateless протокол, идеально сочетается с JWT: токен передаётся в заголовке
  `Authorization: Bearer <token>` при каждом запросе.
- Content-сервис валидирует токен локально (проверка подписи + Redis blacklist),
  без обращения к Auth-сервису — низкая латентность, высокая масштабируемость.
- Альтернативы: GraphQL (гибкие запросы, оверхед парсинга), gRPC (бинарный,
  низкая латентность, сложнее в отладке). Для контент-сервиса REST даёт
  оптимальный баланс простоты и производительности.

### 2. Утечки токенов: обнаружение и защита

#### Возможные пути утечки
| Вектор | Описание |
|--------|----------|
| XSS | JS-код на странице читает токен из `localStorage` |
| MITM | Перехват трафика при отсутствии HTTPS |
| Логи сервера | Токен попадает в URL-параметр и пишется в лог |
| Утечка БД/Redis | Скомпрометированное хранилище сессий |
| Скомпрометированное устройство | Кража из памяти/хранилища браузера |

#### Как определить, что токен украден

1. **Refresh token reuse detection** (реализовано).
   После ротации старый refresh-токен помечается как `used` в Redis.
   Если кто-то предъявляет уже использованный refresh-токен —
   все сессии пользователя немедленно аннулируются.

2. **Аномалии в метаданных** (расширение):
   Включить `User-Agent` и грубый геолокационный регион в claims токена.
   При расхождении с текущим запросом — флаг подозрительной активности.

3. **Короткий TTL access-токена** (реализовано: 30 мин).
   Даже при утечке окно атаки ограничено.

#### Меры защиты
- **HTTPS** — обязательно в продакшене (токен зашифрован в транспорте).
- **HttpOnly Cookie** — refresh-токен в cookie недоступен JS (защита от XSS).
  В текущей реализации токен передаётся в теле ответа; для продакшена
  следует перенести refresh в `Set-Cookie: HttpOnly; Secure; SameSite=Strict`.
- **Ротация refresh-токенов** — при каждом обновлении выдаётся новая пара,
  старый refresh аннулируется.
- **Черный список** — при logout access-токен вносится в Redis blacklist с TTL
  равным оставшемуся времени жизни токена.
- **Белый список refresh-токенов** — хранится SHA-256 хеш токена, а не сам токен.
- **Logout-all** — мгновенная инвалидация всех сессий пользователя.

### 3. Система ролей

Две роли: `admin` и `user`.

```
/content/shared      ←  обе роли        (общий контент)
/content/admin-only  ←  только admin    (отчёты, управление)
/content/user-only   ←  только user     (личный кабинет)
/content/my-feed     ←  обе роли        (shared + ролевой блок)
```

Реализация через `require_role(*roles)` — dependency factory в
`app/auth/dependencies.py`. Добавить новую роль — достаточно расширить
`UserRole` enum и передать её в `require_role`.

### 4. Контейнеризация

`Dockerfile` — многослойный образ на базе `python:3.12-slim`.
`docker-compose.yml` — два сервиса:
- `api` — FastAPI-приложение
- `redis` — Redis 7 Alpine с healthcheck и volume для персистентности

```bash
docker compose up --build    # запуск
docker compose down -v       # остановка + удаление volumes
```

---

## Схема работы токенов

```
Логин
  │
  ├─► create_access_token  (30 мин)
  │      payload: sub, role, jti, type=access
  │
  └─► create_refresh_token (7 дней)
         payload: sub, jti, type=refresh
         Redis WHITELIST: whitelist:{user_id}:{jti} = sha256(token)

Запрос к защищённому endpoint
  │
  ├─► декодировать access-токен (проверка подписи + exp)
  └─► проверить Redis BLACKLIST: blacklist:{jti}
      ✓ не найден → разрешить
      ✗ найден   → 401

Ротация (refresh)
  │
  ├─► проверить was_used(jti) → если да: инвалидировать все сессии, 401
  ├─► проверить whitelist_check → если нет: 401
  ├─► whitelist_remove(old_jti)
  ├─► mark_used(old_jti)           ← ключ живёт до истечения старого токена
  └─► выдать новую пару токенов, whitelist_add(new_jti)

Логаут
  ├─► blacklist_add(access_jti, remaining_ttl)
  └─► (logout-all) whitelist_remove_all(user_id)
```
