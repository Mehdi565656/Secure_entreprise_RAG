from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings

STORE = "secure-rag"  # the name of the application's OpenFGA store


class Settings(BaseSettings):
    """Read from environment variables. No defaults, so a missing value stops startup."""

    database_url: SecretStr
    openfga_url: str
    openfga_api_key: SecretStr
    keycloak_management_url: str
    oidc_issuer: str
    oidc_audience: str
    oidc_keys_url: str
    models_dir: Path


@lru_cache
def get_settings() -> Settings:
    return Settings()
