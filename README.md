# TRSP3 — Контрольная работа №3 (FastAPI)

## Установка

```bash
pip install -r requirements.txt
```

Если при `/register` падает `bcrypt` (500 с ошибкой про 72 bytes), переустановите совместимую версию:
```bash
pip install -U bcrypt==4.0.1
```

## Переменные окружения

Скопируйте пример и отредактируйте:

```bash
cp .env.example .env
```

Ключевые переменные:
- `MODE=DEV|PROD`
- `DOCS_USER`, `DOCS_PASSWORD` (только для DEV-доступа к `/docs` и `/openapi.json`)
- `JWT_SECRET_KEY`, `JWT_ALGORITHM`, `JWT_EXPIRES_SECONDS`

## Запуск

```bash
uvicorn main:app --reload
```

## Проверка эндпоинтов (curl)

### Регистрация (rate limit: 1/min)
```bash
curl.exe -i -X POST "http://127.0.0.1:8000/register" `
  -H "Content-Type: application/json" `
  --data-raw '{"username":"alice","password":"qwerty123"}'
```

### Basic Auth логин (GET /login)
```bash
curl -i -u alice:qwerty123 "http://127.0.0.1:8000/login"
```

### JWT логин (POST /login, rate limit: 5/min)
```bash
curl.exe -i -X POST "http://127.0.0.1:8000/login" `
  -H "Content-Type: application/json" `
  --data-raw '{"username":"alice","password":"qwerty123"}'
```

### Защищённый ресурс (JWT)
```bash
curl -i "http://127.0.0.1:8000/protected_resource" ^
  -H "Authorization: Bearer <TOKEN>"
```

### Документация

DEV:
```bash
curl -i -u admin:admin "http://127.0.0.1:8000/docs"
curl -i -u admin:admin "http://127.0.0.1:8000/openapi.json"
```

PROD:
```bash
curl -i "http://127.0.0.1:8000/docs"
curl -i "http://127.0.0.1:8000/openapi.json"
```
