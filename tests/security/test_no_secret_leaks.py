import pytest
from fastapi.testclient import TestClient

from secure_rag.config import get_settings
from tests.conftest import DATABASE_PASSWORD


def test_failed_health_check_reveals_no_connection_details(
    client: TestClient, caplog: pytest.LogCaptureFixture
) -> None:
    response = client.get("/health")
    assert response.status_code == 503
    assert "health check failed: postgres" in caplog.text
    for output in (response.text, caplog.text):
        assert DATABASE_PASSWORD not in output
        assert "127.0.0.1" not in output


def test_settings_hide_the_database_password(client: TestClient) -> None:
    assert DATABASE_PASSWORD not in repr(get_settings())
