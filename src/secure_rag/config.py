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
    oidc_client_id: str
    oidc_backchannel_url: str  # the issuer's address inside the network
    public_url: str  # where browsers find this application
    audit_key: SecretStr
    models_dir: Path


@lru_cache
def get_settings() -> Settings:
    return Settings()
