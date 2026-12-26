from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Read from environment variables. No defaults, so a missing value stops startup."""

    database_url: SecretStr
    openfga_url: str
    keycloak_management_url: str


@lru_cache
def get_settings() -> Settings:
    return Settings()
