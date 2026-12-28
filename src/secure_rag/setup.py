"""Prepare the database and the permission store. Runs before the app starts, as the owner.

The app itself never gets the owner's password. Running this twice changes nothing.
"""

from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings

from secure_rag.auth.openfga import OpenFGA
from secure_rag.config import STORE
from secure_rag.db.migrate import migrate


class SetupSettings(BaseSettings):
    owner_database_url: SecretStr
    openfga_url: str
    openfga_api_key: SecretStr


def main() -> None:
    settings = SetupSettings()
    migrate(settings.owner_database_url.get_secret_value())
    with OpenFGA(settings.openfga_url, settings.openfga_api_key.get_secret_value(), STORE) as fga:
        fga.setup(Path("policies/model.json"))


if __name__ == "__main__":
    main()
