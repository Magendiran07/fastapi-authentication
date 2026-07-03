from contextlib import asynccontextmanager
from fastapi import FastAPI, HTTPException
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import SQLAlchemyError

from app.database import Base, engine
from app.models import models  # noqa: F401 – register models
from app.routers import auth_router, users_router, admin_router
from app.middleware.audit import AuditMiddleware
from app.utils.exception_handlers import (
    http_exception_handler,
    validation_exception_handler,
    sqlalchemy_exception_handler,
    generic_exception_handler,
)
from app.utils.logging_config import setup_logging
from app.models.models import Role, RoleEnum
from app.database import SessionLocal

setup_logging()


@asynccontextmanager
async def lifespan(app: FastAPI):
    Base.metadata.create_all(bind=engine)
    _seed_roles()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="FastAPI Auth System",
    description="""
## Authentication & Authorization API

Full-featured auth system with:
- **JWT** access & refresh tokens
- **RBAC** (Admin / Manager / Employee)
- **Account locking** after failed attempts
- **Audit logging** for all sensitive actions
- **Secure password** validation (bcrypt)

### Authentication Flow
1. `POST /auth/register` – create account
2. `POST /auth/login` – receive access + refresh tokens
3. Use `Authorization: Bearer <access_token>` on protected routes
4. `POST /auth/refresh` – rotate tokens before expiry
5. `POST /auth/logout` – revoke refresh token
""",
    version="1.0.0",
    contact={"name": "API Support"},
    license_info={"name": "MIT"},
)

# Middleware
app.add_middleware(AuditMiddleware)

# Exception handlers
app.add_exception_handler(HTTPException, http_exception_handler)
app.add_exception_handler(RequestValidationError, validation_exception_handler)
app.add_exception_handler(SQLAlchemyError, sqlalchemy_exception_handler)
app.add_exception_handler(Exception, generic_exception_handler)

# Routers
app.include_router(auth_router)
app.include_router(users_router)
app.include_router(admin_router)


def _seed_roles():
    db = SessionLocal()
    try:
        for role_name in RoleEnum:
            if not db.query(Role).filter(Role.name == role_name).first():
                db.add(Role(name=role_name))
        db.commit()
    finally:
        db.close()


@app.get("/health", tags=["Health"])
def health():
    return {"status": "ok"}
