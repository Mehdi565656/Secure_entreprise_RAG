"""S1: only a current, correctly signed token for this API is an identity."""

import base64
import hashlib
import hmac
import json
import time
from typing import Any

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from secure_rag.auth.tokens import Claims, InvalidToken, TokenVerifier

ISSUER = "http://issuer.invalid"
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def claims(**changes: Any) -> dict[str, Any]:
    now = int(time.time())
    valid = {
        "iss": ISSUER,
        "aud": "secure-rag-api",
        "sub": "redwood-hr-1",
        "tenant": "redwood",
        "iat": now,
        "exp": now + 60,
    }
    return {name: value for name, value in {**valid, **changes}.items() if value is not None}


def token(key: Any = KEY, kid: str = "k1", **changes: Any) -> str:
    return jwt.encode(claims(**changes), key, algorithm="RS256", headers={"kid": kid})


@pytest.fixture
def verifier(monkeypatch: pytest.MonkeyPatch) -> TokenVerifier:
    public = json.loads(jwt.algorithms.RSAAlgorithm.to_jwk(KEY.public_key()))
    keys = {"keys": [{**public, "kid": "k1", "use": "sig", "alg": "RS256"}]}
    monkeypatch.setattr(jwt.PyJWKClient, "fetch_data", lambda self: keys)
    return TokenVerifier(ISSUER, "secure-rag-api", "http://issuer.invalid/keys")


def test_a_valid_token_gives_the_identity(verifier: TokenVerifier) -> None:
    assert verifier.verify(token()) == Claims("redwood-hr-1", "redwood")


@pytest.mark.parametrize(
    "changes",
    [
        {"exp": int(time.time()) - 1},
        {"exp": None},
        {"iat": None},
        {"nbf": int(time.time()) + 3600},
        {"aud": "secure-rag-web"},  # an ID token for the browser client
        {"aud": None},
        {"iss": "http://evil.invalid"},
        {"iss": None},
        {"sub": None},
        {"sub": ""},
        {"tenant": None},
        {"tenant": ""},
        {"tenant": ["redwood", "apex"]},
    ],
    ids=str,
)
def test_wrong_claims_are_refused(verifier: TokenVerifier, changes: dict[str, Any]) -> None:
    with pytest.raises(InvalidToken):
        verifier.verify(token(**changes))


def part(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).rstrip(b"=").decode()


def test_forged_signatures_are_refused(verifier: TokenVerifier) -> None:
    head, body, signature = token().split(".")
    other_body = token(sub="redwood-executive").split(".")[1]
    # The public key is no secret, so it must not work as an HMAC password. PyJWT refuses to make
    # such a token, but an attacker would not use PyJWT.
    public_key = KEY.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    signed = f"{part(b'{"alg":"HS256","kid":"k1"}')}.{body}"
    mac = part(hmac.digest(public_key, signed.encode(), hashlib.sha256))
    forged = [
        token(OTHER_KEY),
        token(kid="unknown"),
        f"{head}.{other_body}.{signature}",
        f"{head}.{body}.",
        f"{part(b'{"alg":"none","kid":"k1"}')}.{body}.",
        f"{signed}.{mac}",
        "",
        "not a token",
    ]
    for value in forged:
        with pytest.raises(InvalidToken):
            verifier.verify(value)
