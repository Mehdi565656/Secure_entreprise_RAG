from collections.abc import Iterator
from pathlib import Path
from uuid import uuid4

import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg_pool import ConnectionPool
from testcontainers.community.postgres import PostgresContainer
from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import HttpWaitStrategy

from secure_rag.api import limits, main
from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.sessions import sessions
from secure_rag.config import get_settings
from secure_rag.db.migrate import migrate

DATABASE_PASSWORD = "db-password-for-tests"
POSTGRES = "pgvector/pgvector:1.0.0-pg18-trixie"
OPENFGA = "openfga/openfga:v1.23.1"


@pytest.fixture(scope="session")
def database() -> Iterator[str]:
    """The owner's address of a real, migrated database."""
    with PostgresContainer(POSTGRES, driver=None) as container:
        url = container.get_connection_url()
        migrate(url)
        migrate(url)  # a second run must do nothing
        with psycopg.connect(url) as connection:
            connection.execute("ALTER ROLE secure_rag_app LOGIN PASSWORD 'app'")
            connection.execute("ALTER ROLE secure_rag_worker LOGIN PASSWORD 'worker'")
            connection.execute("ALTER ROLE secure_rag_ingest LOGIN PASSWORD 'ingest'")
        yield url


@pytest.fixture
def owner(database: str) -> Iterator[psycopg.Connection]:
    """An empty database, seen by the role that owns the tables."""
    with psycopg.connect(database, autocommit=True) as connection:
        connection.execute("TRUNCATE tenants CASCADE")
        yield connection


@pytest.fixture
def pool(database: str) -> Iterator[ConnectionPool]:
    """The application's own connections, logged in as its restricted role."""
    url = psycopg.conninfo.make_conninfo(database, user="secure_rag_app", password="app")
    with ConnectionPool(url, min_size=1, max_size=4, timeout=10) as connections:
        yield connections


@pytest.fixture
def worker(database: str) -> Iterator[psycopg.Connection]:
    """The connection of the service that copies permissions."""
    url = psycopg.conninfo.make_conninfo(database, user="secure_rag_worker", password="worker")
    with psycopg.connect(url, autocommit=True) as connection:
        yield connection


@pytest.fixture(scope="session")
def openfga_url() -> Iterator[str]:
    container = DockerContainer(OPENFGA).with_command("run").with_exposed_ports(8080)
    container.waiting_for(HttpWaitStrategy(8080, "/healthz"))
    with container:
        yield f"http://{container.get_container_host_ip()}:{container.get_exposed_port(8080)}"


@pytest.fixture
def permissions(openfga_url: str) -> Iterator[OpenFGA]:
    """A new, empty store with the real model."""
    with OpenFGA(openfga_url, "unused", str(uuid4())) as client:
        client.setup(Path("policies/model.json"))
        yield client


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """App whose dependencies all point at a closed local port."""
    monkeypatch.setenv("DATABASE_URL", f"postgresql://app:{DATABASE_PASSWORD}@127.0.0.1:1/db")
    monkeypatch.setenv("OPENFGA_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("OPENFGA_API_KEY", "key-for-tests")
    monkeypatch.setenv("KEYCLOAK_MANAGEMENT_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("OIDC_ISSUER", "http://issuer.invalid")
    monkeypatch.setenv("OIDC_AUDIENCE", "secure-rag-api")
    monkeypatch.setenv("OIDC_CLIENT_ID", "secure-rag-web")
    monkeypatch.setenv("OIDC_BACKCHANNEL_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("PUBLIC_URL", "http://testserver")
    monkeypatch.setenv("AUDIT_KEY", "audit-key-for-tests")
    monkeypatch.setenv("MODELS_DIR", "no-models")
    get_settings.cache_clear()
    for limit in (limits.questions, limits.changes):
        limit._times.clear()
    sessions.clear()
    with TestClient(main.app) as test_client:
        yield test_client
    get_settings.cache_clear()
