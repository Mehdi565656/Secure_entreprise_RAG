from collections.abc import Iterator

import pytest
from fastapi.testclient import TestClient

from secure_rag.api import main
from secure_rag.config import get_settings

DATABASE_PASSWORD = "db-password-for-tests"


@pytest.fixture
def client(monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """App whose dependencies all point at a closed local port."""
    monkeypatch.setenv("DATABASE_URL", f"postgresql://app:{DATABASE_PASSWORD}@127.0.0.1:1/db")
    monkeypatch.setenv("OPENFGA_URL", "http://127.0.0.1:1")
    monkeypatch.setenv("KEYCLOAK_MANAGEMENT_URL", "http://127.0.0.1:1")
    get_settings.cache_clear()
    with TestClient(main.app) as test_client:
        yield test_client
    get_settings.cache_clear()
