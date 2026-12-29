"""Load the generated company and labels, and compare what each user can read with the oracle."""

import csv
import json
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

import psycopg
from psycopg_pool import ConnectionPool

from evals.oracle.access import Document, User, can_read
from secure_rag.auth.openfga import OpenFGA
from secure_rag.auth.policy import Tuple, document_tuples, user_tuples
from secure_rag.auth.projection import publish
from secure_rag.db.session import acting_as

COMPANY = Path("data/permissions/company.json")


def load_company(
    connection: psycopg.Connection,
    permissions: OpenFGA,
    subjects: Mapping[str, str] | None = None,
) -> None:
    """Tenants, users and memberships. Without `subjects`, a user's ID is their sign-in subject."""
    company = json.loads(COMPANY.read_text(encoding="utf-8"))
    for tenant in company["tenants"]:
        connection.execute(
            "INSERT INTO tenants VALUES (%s, %s) ON CONFLICT DO NOTHING",
            (tenant["id"], tenant["name"]),
        )
    memberships = [
        Tuple(f"tenant:{group['tenant']}", "tenant", f"group:{group['id']}")
        for group in company["groups"]
    ]
    for user in company["users"]:
        connection.execute(
            "INSERT INTO users VALUES (%s, %s, %s, %s)"
            " ON CONFLICT (id) DO UPDATE SET oidc_subject = excluded.oidc_subject",
            (
                user["id"],
                user["tenant"],
                subjects[user["id"]] if subjects else user["id"],
                user["status"],
            ),
        )
        if user["status"] == "active":
            keys = ("id", "tenant", "department", "role", "projects", "groups")
            memberships += user_tuples(*(user[key] for key in keys))
    permissions.write(memberships)


def publish_labels(
    connection: psycopg.Connection, permissions: OpenFGA, labels: list[dict[str, Any]]
) -> None:
    """Rows like those of `labels.csv`. Their documents must already be loaded."""
    ids = {
        (tenant, source): str(document)
        for tenant, source, document in connection.execute(
            "SELECT tenant_id, source_id, id FROM documents"
        )
    }
    documents: dict[str, list[Tuple]] = {}
    for row in labels:
        document = ids[row["tenant"], row["doc_id"]]
        documents[document] = document_tuples(
            document,
            row["tenant"],
            row["owner_department"],
            row["project"],
            row["sensitivity"],
            row["grants"].split(),
        )
    publish(connection, permissions, documents)


def read_labels(profile: str) -> list[dict[str, Any]]:
    with Path(f"data/permissions/{profile}/labels.csv").open(encoding="utf-8", newline="") as file:
        return list(csv.DictReader(file))


def compare(
    owner: psycopg.Connection,
    pool: ConnectionPool,
    permissions: OpenFGA,
    users: dict[str, User],
    documents: dict[str, Document],
) -> list[dict[str, Any]]:
    """For each user, how many documents each layer allows and where it disagrees."""
    ids = {
        source: str(document)
        for source, document in owner.execute("SELECT source_id, id FROM documents")
    }

    def check(user: User) -> dict[str, Any]:
        expected = {ids[d.id] for d in documents.values() if can_read(user, d)}
        principals = permissions.principals(user.id, user.tenant)
        with acting_as(pool, user.tenant, principals=principals) as connection:
            listed = connection.execute("SELECT id FROM documents").fetchall()
            texts = connection.execute("SELECT DISTINCT document_id FROM chunks").fetchall()
        live = permissions.readable(user.id, ids.values())
        layers = {
            "documents": {str(row[0]) for row in listed},
            "chunks": {str(row[0]) for row in texts},
            "live": live,
        }
        return {
            "user": user.id,
            "expected": len(expected),
            **{f"{name}_leaked": len(found - expected) for name, found in layers.items()},
            **{f"{name}_hidden": len(expected - found) for name, found in layers.items()},
        }

    with ThreadPoolExecutor(4) as threads:
        return list(threads.map(check, users.values()))
