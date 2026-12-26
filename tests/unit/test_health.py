import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from secure_rag.api import main
from secure_rag.config import Settings


def test_healthy_when_every_service_answers(
    client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in main.CHECKS:
        monkeypatch.setitem(main.CHECKS, name, lambda: None)
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


@pytest.mark.parametrize("down", ["postgres", "openfga", "keycloak"])
def test_one_service_down_makes_the_app_unhealthy(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, down: str
) -> None:
    for name in main.CHECKS:
        if name != down:
            monkeypatch.setitem(main.CHECKS, name, lambda: None)
    response = client.get("/health")
    assert response.status_code == 503
    services = response.json()["services"]
    assert [name for name, status in services.items() if status != "ok"] == [down]


def test_missing_configuration_is_an_error(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ("DATABASE_URL", "OPENFGA_URL", "KEYCLOAK_MANAGEMENT_URL"):
        monkeypatch.delenv(name, raising=False)
    with pytest.raises(ValidationError):
        Settings()
