"""Who is asking. The answer comes only from a verified Keycloak access token (F1, S1)."""

from typing import NamedTuple

import jwt


class Claims(NamedTuple):
    subject: str
    tenant: str


class InvalidToken(Exception):
    pass


class TokenVerifier:
    def __init__(self, issuer: str, audience: str, keys_url: str) -> None:
        self._issuer = issuer
        self._audience = audience
        self._keys = jwt.PyJWKClient(keys_url, timeout=5)

    def verify(self, token: str) -> Claims:
        try:
            claims = jwt.decode(
                token,
                self._keys.get_signing_key_from_jwt(token).key,
                algorithms=["RS256"],  # never taken from the token itself
                issuer=self._issuer,
                audience=self._audience,
                options={"require": ["exp", "iat", "iss", "aud", "sub"]},
            )
        except jwt.PyJWTError as error:
            raise InvalidToken(type(error).__name__) from None
        subject, tenant = claims["sub"], claims.get("tenant")
        if not (isinstance(tenant, str) and subject and tenant):
            raise InvalidToken("no tenant")
        return Claims(subject, tenant)
