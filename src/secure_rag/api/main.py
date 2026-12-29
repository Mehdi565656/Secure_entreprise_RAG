import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from pathlib import Path

import httpx2
import psycopg
from fastapi import FastAPI, Request, Response
from fastapi.exception_handlers import http_exception_handler, request_validation_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.exceptions import HTTPException

from secure_rag.api import pages, signin, uploads
from secure_rag.api.limits import SafeHttp
from secure_rag.api.routes import router
from secure_rag.auth.openfga import PermissionsUnavailable
from secure_rag.config import get_settings

logger = logging.getLogger(__name__)
TIMEOUT_SECONDS = 2


@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    get_settings()  # fail at startup, not on the first request
    yield


# The built-in API docs load scripts from a CDN, which S18 forbids.
app = FastAPI(title="secure-rag", lifespan=lifespan, openapi_url=None)
app.include_router(router)
app.include_router(uploads.router)
app.include_router(signin.router)
app.include_router(pages.router)
app.mount("/static", StaticFiles(directory=Path(__file__).parent / "static"))
app.add_middleware(SafeHttp)


@app.exception_handler(PermissionsUnavailable)
@app.exception_handler(psycopg.Error)
@app.exception_handler(httpx2.HTTPError)
def unavailable(request: Request, error: Exception) -> Response:
    """A failed service ends the request with no documents (S2) and no details."""
    logger.error("request failed: %s", type(error).__name__)
    if _is_api(request):
        return JSONResponse({"detail": "Service unavailable"}, 503)
    return pages.error_page(request, 503, "Something is not working right now. Try again later.")


@app.exception_handler(HTTPException)
async def refused(request: Request, error: HTTPException) -> Response:
    if _is_api(request):
        return await http_exception_handler(request, error)
    return pages.error_page(request, error.status_code, error.detail)


@app.exception_handler(RequestValidationError)
async def invalid(request: Request, error: RequestValidationError) -> Response:
    if _is_api(request):
        return await request_validation_exception_handler(request, error)
    return pages.error_page(request, 422, "That is not valid.")


def _is_api(request: Request) -> bool:
    return request.url.path.startswith("/api/")


def check_postgres() -> None:
    url = get_settings().database_url.get_secret_value()
    with psycopg.connect(url, connect_timeout=TIMEOUT_SECONDS) as connection:
        connection.execute("SELECT 1")


def check_http(url: str) -> None:
    # trust_env=False: internal calls must not be routed through a proxy.
    httpx2.get(url, timeout=TIMEOUT_SECONDS, trust_env=False).raise_for_status()


def check_openfga() -> None:
    check_http(f"{get_settings().openfga_url}/healthz")


def check_keycloak() -> None:
    check_http(f"{get_settings().keycloak_management_url}/health/ready")


CHECKS: dict[str, Callable[[], None]] = {
    "postgres": check_postgres,
    "openfga": check_openfga,
    "keycloak": check_keycloak,
}


@app.get("/health")
def health(response: Response) -> dict[str, str | dict[str, str]]:
    services = {}
    for name, check in CHECKS.items():
        try:
            check()
            services[name] = "ok"
        except Exception as error:
            # Type only: messages can contain hosts, users or connection strings.
            logger.warning("health check failed: %s (%s)", name, type(error).__name__)
            services[name] = "unavailable"
    healthy = all(status == "ok" for status in services.values())
    if not healthy:
        response.status_code = 503
    return {"status": "ok" if healthy else "unavailable", "services": services}
