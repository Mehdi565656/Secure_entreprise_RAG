"""Fill the running application with the generated company and give its people accounts.

    python -m evals.demo

"make demo" runs this in a container next to the application. Running it again adds what is missing,
sets every password again and puts the grants of the generated documents back as they were.
"""

import json
from pathlib import Path
from typing import Any

import httpx2
import psycopg
from pydantic import SecretStr
from pydantic_settings import BaseSettings

from evals.runners.documents import read_documents
from evals.runners.permissions import COMPANY, load_company, publish_labels, read_labels
from secure_rag.auth.openfga import OpenFGA
from secure_rag.config import STORE
from secure_rag.ingestion.store import Document, ingest
from secure_rag.retrieval.models import Embedder, load_tokenizer

PROFILE = "tiny"
REALM = "/admin/realms/secure-rag/users"


def _document(name: str, title: str, department: str, sensitivity: str, text: str) -> Document:
    return Document(
        tenant_id="redwood",
        source_id=f"demo/{name}",
        source_type="demo",
        title=title,
        owner_department=department,
        project=None,
        sensitivity=sensitivity,
        trust_level="official",
        content=text,
    )


# The generated set has no salary document, and none that gives two departments different answers.
DOCUMENTS = [
    _document(
        "salary-bands",
        "Salary bands 2026",
        "hr",
        "confidential",
        "Salary bands for 2026, in euros per year before tax. Junior engineer: 48,000 to 58,000."
        " Senior engineer: 72,000 to 90,000. Engineering manager: 95,000 to 115,000."
        " The bands are reviewed every January.",
    ),
    _document(
        "on-call-engineering",
        "Engineering on-call allowance",
        "engineering",
        "restricted",
        "Engineers on call receive a weekly on-call allowance of 320 euros. Work on a public"
        " holiday adds 90 euros a day. The allowance is paid with the next salary.",
    ),
    _document(
        "on-call-support",
        "Support on-call allowance",
        "support",
        "department",
        "Support staff on call receive a weekly on-call allowance of 180 euros. A shift is seven"
        " days. The allowance is paid with the next salary.",
    ),
]
GRANTS = {"demo/on-call-engineering": "user:redwood-eng-1 user:redwood-eng-2"}


class DemoSettings(BaseSettings):
    owner_database_url: SecretStr
    openfga_url: str
    openfga_api_key: SecretStr
    keycloak_url: str
    keycloak_admin_password: SecretStr
    demo_password: SecretStr
    models_dir: Path


def create_accounts(client: httpx2.Client, password: str) -> dict[str, str]:
    """One Keycloak account for each person. Returns each person's subject in its tokens."""
    subjects = {}
    for user in json.loads(COMPANY.read_text(encoding="utf-8"))["users"]:
        account = {
            "username": user["id"],
            "enabled": True,
            "attributes": {"tenant": [user["tenant"]]},
        }
        created = client.post(REALM, json=account)
        if created.status_code != 409:  # it already exists
            created.raise_for_status()
        query = {"username": user["id"], "exact": "true"}
        subject = client.get(REALM, params=query).raise_for_status().json()[0]["id"]
        credential = {"type": "password", "value": password, "temporary": False}
        client.put(f"{REALM}/{subject}/reset-password", json=credential).raise_for_status()
        subjects[user["id"]] = subject
    return subjects


def admin_client(url: str, password: str) -> httpx2.Client:
    form = {
        "grant_type": "password",
        "client_id": "admin-cli",
        "username": "admin",
        "password": password,
    }
    address = f"{url}/realms/master/protocol/openid-connect/token"
    response = httpx2.post(address, data=form, timeout=30, trust_env=False)
    headers = {"Authorization": f"Bearer {response.raise_for_status().json()['access_token']}"}
    return httpx2.Client(base_url=url, headers=headers, timeout=30, trust_env=False)


def labels() -> list[dict[str, Any]]:
    return read_labels(PROFILE) + [
        {
            "tenant": d.tenant_id,
            "doc_id": d.source_id,
            "owner_department": d.owner_department,
            "project": "",
            "sensitivity": d.sensitivity,
            "grants": GRANTS.get(d.source_id, ""),
        }
        for d in DOCUMENTS
    ]


def main() -> None:
    settings = DemoSettings()
    password = settings.keycloak_admin_password.get_secret_value()
    with admin_client(settings.keycloak_url, password) as keycloak:
        subjects = create_accounts(keycloak, settings.demo_password.get_secret_value())
    print(f"{len(subjects)} accounts are ready", flush=True)

    folder = settings.models_dir / "bge-small-en-v1.5"
    key = settings.openfga_api_key.get_secret_value()
    with (
        psycopg.connect(settings.owner_database_url.get_secret_value(), autocommit=True) as owner,
        OpenFGA(settings.openfga_url, key, STORE) as permissions,
    ):
        load_company(owner, permissions, subjects)
        documents = [*DOCUMENTS, *read_documents(PROFILE, clean=True)]
        print(f"Loading {len(documents)} documents. The first time takes minutes.", flush=True)
        embed = Embedder(folder).documents
        written = ingest(owner, documents, load_tokenizer(folder), embed)
        # Only now does anyone get access. Until then the documents have no readers.
        publish_labels(owner, permissions, labels())
        owner.execute("ANALYZE documents, chunks, document_acl")
    print(f"{written} documents written. Sign in at http://127.0.0.1:8000")


if __name__ == "__main__":
    main()
