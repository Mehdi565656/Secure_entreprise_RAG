"""A real sign-in: authorization code with PKCE against the realm file the app uses."""

import base64
import hashlib
import html
import re
import secrets
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import httpx2
import pytest
from testcontainers.core.container import DockerContainer
from testcontainers.core.wait_strategies import HttpWaitStrategy

from secure_rag.auth.tokens import Claims, InvalidToken, TokenVerifier

IMAGE = "quay.io/keycloak/keycloak:26.8.4"
PASSWORD = secrets.token_hex(16)
CALLBACK = "http://127.0.0.1:8000/auth/callback"


@pytest.fixture(scope="module")
def realm() -> Iterator[httpx2.Client]:
    """The realm with one user, `anna` of redwood."""
    container = DockerContainer(IMAGE).with_command("start-dev --import-realm")
    container.with_env("KC_BOOTSTRAP_ADMIN_USERNAME", "admin")
    container.with_env("KC_BOOTSTRAP_ADMIN_PASSWORD", PASSWORD)
    container.with_volume_mapping(
        str(Path("deploy/keycloak").resolve()), "/opt/keycloak/data/import"
    )
    container.with_exposed_ports(8080)
    container.waiting_for(HttpWaitStrategy(8080, "/realms/secure-rag").with_startup_timeout(180))
    with container:
        url = f"http://{container.get_container_host_ip()}:{container.get_exposed_port(8080)}"
        with httpx2.Client(base_url=url, timeout=30) as client:
            client.headers["Authorization"] = f"Bearer {admin_token(client)}"
            user = {
                "username": "anna",
                "enabled": True,
                "attributes": {"tenant": ["redwood"]},
                "credentials": [{"type": "password", "value": PASSWORD}],
            }
            client.post("/admin/realms/secure-rag/users", json=user).raise_for_status()
            yield client


def admin_token(client: httpx2.Client) -> str:
    form = {
        "grant_type": "password",
        "client_id": "admin-cli",
        "username": "admin",
        "password": PASSWORD,
    }
    response = client.post("/realms/master/protocol/openid-connect/token", data=form)
    return str(response.raise_for_status().json()["access_token"])


def sign_in(realm: httpx2.Client, challenge: dict[str, str]) -> dict[str, list[str]]:
    """Follow the login page as a browser would. Returns the callback's parameters."""
    with httpx2.Client(base_url=realm.base_url, timeout=30) as browser:
        query = {
            "client_id": "secure-rag-web",
            "response_type": "code",
            "redirect_uri": CALLBACK,
            "scope": "openid",
            **challenge,
        }
        page = browser.get("/realms/secure-rag/protocol/openid-connect/auth", params=query)
        if page.is_redirect:
            return parse_qs(urlsplit(page.headers["location"]).query)
        action = re.search(r'<form[^>]+action="([^"]+)"', page.text)
        assert action, page.status_code
        for cookie in browser.cookies.jar:
            cookie.secure = (
                False  # browsers send these to this machine without TLS, httpx2 does not
            )
        form = {"username": "anna", "password": PASSWORD}
        done = browser.post(html.unescape(action.group(1)), data=form)
        assert done.headers["location"].startswith(CALLBACK)
        return parse_qs(urlsplit(done.headers["location"]).query)


def exchange(realm: httpx2.Client, code: str, verifier: str) -> httpx2.Response:
    form = {
        "grant_type": "authorization_code",
        "client_id": "secure-rag-web",
        "redirect_uri": CALLBACK,
        "code": code,
        "code_verifier": verifier,
    }
    return realm.post("/realms/secure-rag/protocol/openid-connect/token", data=form)


def pkce(verifier: str) -> dict[str, str]:
    digest = hashlib.sha256(verifier.encode()).digest()
    challenge = base64.urlsafe_b64encode(digest).rstrip(b"=").decode()
    return {"code_challenge": challenge, "code_challenge_method": "S256"}


def test_a_real_access_token_is_accepted_and_an_id_token_is_not(realm: httpx2.Client) -> None:
    secret = secrets.token_urlsafe(48)
    code = sign_in(realm, pkce(secret))["code"][0]
    tokens: dict[str, Any] = exchange(realm, code, secret).raise_for_status().json()
    issuer = f"{str(realm.base_url).rstrip('/')}/realms/secure-rag"
    verifier = TokenVerifier(issuer, "secure-rag-api", f"{issuer}/protocol/openid-connect/certs")
    users = realm.get("/admin/realms/secure-rag/users").json()
    assert verifier.verify(tokens["access_token"]) == Claims(users[0]["id"], "redwood")
    for other in ("id_token", "refresh_token"):
        with pytest.raises(InvalidToken):
            verifier.verify(tokens[other])
    with pytest.raises(InvalidToken):
        verifier.verify(admin_token(realm))  # signed by the same server, for another realm


def test_a_stolen_code_is_useless_without_the_verifier(realm: httpx2.Client) -> None:
    code = sign_in(realm, pkce(secrets.token_urlsafe(48)))["code"][0]
    assert exchange(realm, code, secrets.token_urlsafe(48)).status_code == 400


def test_sign_in_without_pkce_is_refused(realm: httpx2.Client) -> None:
    assert sign_in(realm, {})["error"] == ["invalid_request"]


def test_only_an_administrator_can_change_a_users_tenant(realm: httpx2.Client) -> None:
    profile = realm.get("/admin/realms/secure-rag/users/profile").raise_for_status().json()
    tenant = next(a for a in profile["attributes"] if a["name"] == "tenant")
    assert tenant["permissions"]["edit"] == ["admin"]
    # Attributes outside the profile must stay refused, not become editable.
    assert profile.get("unmanagedAttributePolicy") in (None, "ADMIN_VIEW")
