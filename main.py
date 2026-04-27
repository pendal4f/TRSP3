from fastapi import Body, Depends, FastAPI, HTTPException, Request, status
from fastapi.openapi.docs import get_swagger_ui_html
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse
from passlib.context import CryptContext
from pydantic import BaseModel
from pydantic_settings import BaseSettings, SettingsConfigDict
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address

import jwt
import secrets
import time


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    MODE: str = "DEV"  # DEV | PROD
    DOCS_USER: str = "admin"
    DOCS_PASSWORD: str = "admin"

    JWT_SECRET_KEY: str = "change_me"
    JWT_ALGORITHM: str = "HS256"
    JWT_EXPIRES_SECONDS: int = 900


settings = Settings()
mode = settings.MODE.upper().strip()
if mode not in {"DEV", "PROD"}:
    raise RuntimeError("MODE must be DEV or PROD")


pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")


class UserBase(BaseModel):
    username: str


class User(UserBase):
    password: str


class UserInDB(UserBase):
    hashed_password: str


fake_users_db: dict[str, UserInDB] = {}


def _find_user(username: str) -> UserInDB | None:
    for existing_username, user in fake_users_db.items():
        if secrets.compare_digest(existing_username, username):
            return user
    return None


def _verify_password(plain_password: str, hashed_password: str) -> bool:
    return pwd_context.verify(plain_password, hashed_password)


def _hash_password(password: str) -> str:
    return pwd_context.hash(password)


def _docs_basic_auth(request: Request) -> None:
    if mode != "DEV":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND)

    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Basic "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Basic"},
        )

    import base64

    try:
        decoded = base64.b64decode(auth.removeprefix("Basic ").strip()).decode("utf-8")
        username, password = decoded.split(":", 1)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Basic"},
        )

    if not (
        secrets.compare_digest(username, settings.DOCS_USER)
        and secrets.compare_digest(password, settings.DOCS_PASSWORD)
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Basic"},
        )


limiter = Limiter(key_func=get_remote_address)

app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.get("/docs", include_in_schema=False, response_class=HTMLResponse)
def custom_docs(request: Request) -> HTMLResponse:
    _docs_basic_auth(request)
    return get_swagger_ui_html(openapi_url="/openapi.json", title="Docs")


@app.get("/openapi.json", include_in_schema=False)
def custom_openapi(request: Request) -> JSONResponse:
    _docs_basic_auth(request)
    return JSONResponse(
        get_openapi(title=app.title, version=app.version, routes=app.routes)
    )


@app.post("/register", status_code=status.HTTP_201_CREATED)
@limiter.limit("1/minute")
def register(request: Request, user: User = Body(...)) -> dict:
    if _find_user(user.username) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT, detail="User already exists"
        )
    fake_users_db[user.username] = UserInDB(
        username=user.username, hashed_password=_hash_password(user.password)
    )
    return {"message": "New user created"}


def auth_user_basic(request: Request) -> UserBase:
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Basic "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Basic"},
        )

    import base64

    try:
        decoded = base64.b64decode(auth.removeprefix("Basic ").strip()).decode("utf-8")
        username, password = decoded.split(":", 1)
    except Exception:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Basic"},
        )

    user_in_db = _find_user(username)
    if user_in_db is None or not _verify_password(password, user_in_db.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            headers={"WWW-Authenticate": "Basic"},
        )
    return UserBase(username=user_in_db.username)


@app.get("/login")
def login_basic(user: UserBase = Depends(auth_user_basic)) -> dict:
    return {"message": "You got my secret, welcome", "username": user.username}


class JwtLoginRequest(BaseModel):
    username: str
    password: str


def authenticate_user(username: str, password: str) -> bool:
    user_in_db = _find_user(username)
    if user_in_db is None:
        return False
    return _verify_password(password, user_in_db.hashed_password)


def _create_access_token(username: str) -> str:
    now = int(time.time())
    payload = {"sub": username, "iat": now, "exp": now + int(settings.JWT_EXPIRES_SECONDS)}
    return jwt.encode(payload, settings.JWT_SECRET_KEY, algorithm=settings.JWT_ALGORITHM)


@app.post("/login")
@limiter.limit("5/minute")
def login_jwt(request: Request, payload: JwtLoginRequest = Body(...)) -> dict:
    user_in_db = _find_user(payload.username)
    if user_in_db is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    if not _verify_password(payload.password, user_in_db.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Authorization failed"
        )

    token = _create_access_token(user_in_db.username)
    return {"access_token": token, "token_type": "bearer"}


def _require_bearer_token(request: Request) -> dict:
    auth = request.headers.get("Authorization")
    if not auth or not auth.startswith("Bearer "):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing token"
        )
    token = auth.removeprefix("Bearer ").strip()
    try:
        return jwt.decode(
            token,
            settings.JWT_SECRET_KEY,
            algorithms=[settings.JWT_ALGORITHM],
        )
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token expired")
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")


@app.get("/protected_resource")
def protected_resource(_: dict = Depends(_require_bearer_token)) -> dict:
    return {"message": "Access granted"}
