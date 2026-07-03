import logging
from fastapi import Request, status
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger("app.auth")


def _error(status_code: int, message: str, detail=None):
    body = {"error": message}
    if detail:
        body["detail"] = detail
    return JSONResponse(status_code=status_code, content=body)


async def http_exception_handler(request: Request, exc):
    logger.warning("HTTP %s: %s | path=%s", exc.status_code, exc.detail, request.url.path)
    return _error(exc.status_code, exc.detail)


async def validation_exception_handler(request: Request, exc: RequestValidationError):
    errors = [{"field": e["loc"][-1], "message": e["msg"]} for e in exc.errors()]
    return _error(status.HTTP_422_UNPROCESSABLE_ENTITY, "Validation error", errors)


async def sqlalchemy_exception_handler(request: Request, exc: SQLAlchemyError):
    logger.error("Database error: %s | path=%s", str(exc), request.url.path)
    return _error(status.HTTP_500_INTERNAL_SERVER_ERROR, "Database error")


async def generic_exception_handler(request: Request, exc: Exception):
    logger.exception("Unhandled error: %s | path=%s", str(exc), request.url.path)
    return _error(status.HTTP_500_INTERNAL_SERVER_ERROR, "Internal server error")
