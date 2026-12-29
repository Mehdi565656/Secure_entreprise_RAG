"""What the endpoints need. Each service is made on first use and then shared."""

import logging
from functools import lru_cache
from threading import Lock
from typing import Annotated, NamedTuple

from fastapi import Depends, HTTPException
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from psycopg_pool import ConnectionPool

from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.sessions import Session, browser_session
from secure_rag.auth.tokens import InvalidToken, TokenVerifier
from secure_rag.config import STORE, get_settings
from secure_rag.db.session import find_user
from secure_rag.generation.llm import LLMSettings
from secure_rag.retrieval.models import Embedder, Reranker, load_tokenizer

# The pool's own warnings contain the host and user of the database.
logging.getLogger("psycopg.pool").setLevel(logging.ERROR)
_loading = Lock()


class User(NamedTuple):
    id: str
    tenant: str


class SearchModels:
    def __init__(self) -> None:
        folder = get_settings().models_dir
        self.embedder = Embedder(folder / "bge-small-en-v1.5")
        self.reranker = Reranker(folder / "bge-reranker-base")
        self._tokenizer = load_tokenizer(folder / "bge-small-en-v1.5")

    def count_tokens(self, text: str) -> int:
        return len(self._tokenizer.encode(text, add_special_tokens=False).ids)


@lru_cache
def get_pool() -> ConnectionPool:
    # min_size=0: connect when needed, so the app can start before the database.
    url = get_settings().database_url.get_secret_value()
    return ConnectionPool(url, min_size=0, max_size=10, timeout=5, open=True)


@lru_cache
def get_permissions() -> OpenFGA:
    settings = get_settings()
    return OpenFGA(settings.openfga_url, settings.openfga_api_key.get_secret_value(), STORE)


@lru_cache
def get_verifier() -> TokenVerifier:
    settings = get_settings()
    keys_url = f"{settings.oidc_backchannel_url}/protocol/openid-connect/certs"
    return TokenVerifier(settings.oidc_issuer, settings.oidc_audience, keys_url)


@lru_cache
def _models() -> SearchModels:
    return SearchModels()


def get_models() -> SearchModels:
    with _loading:  # two first requests must not load 1.2 GB each
        return _models()


@lru_cache
def get_llm() -> LLMSettings:
    return LLMSettings()


LLM = Annotated[LLMSettings, Depends(get_llm)]


def current_user(
    pool: Annotated[ConnectionPool, Depends(get_pool)],
    verifier: Annotated[TokenVerifier, Depends(get_verifier)],
    credentials: Annotated[
        HTTPAuthorizationCredentials | None, Depends(HTTPBearer(auto_error=False))
    ],
    session: Annotated[Session | None, Depends(browser_session)],
) -> User:
    """Identity comes only from a verified token: one sent now, or the one used to sign in.

    Every failure looks the same. The user is looked up each time, so removing one works at once.
    """
    refused = HTTPException(401, "Not signed in", {"WWW-Authenticate": "Bearer"})
    if credentials:
        try:
            claims = verifier.verify(credentials.credentials)
        except InvalidToken:
            raise refused from None
    elif session:
        claims = session.claims
    else:
        raise refused
    user = find_user(pool, claims)
    if user is None:
        raise refused
    return User(user, claims.tenant)
