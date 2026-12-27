"""Independent decision on who may read what (plan section 10.2).

This is the referee for the security tests. It reads only the generated permission files and must
never import from `secure_rag`, the OpenFGA model or the generator. `tests/security` checks this.
"""

import csv
import json
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class User:
    id: str
    tenant: str
    department: str
    role: str
    projects: frozenset[str]
    groups: frozenset[str]
    active: bool


@dataclass(frozen=True)
class Document:
    id: str
    tenant: str
    department: str
    project: str
    sensitivity: str
    granted: frozenset[str]


def can_read(user: User, document: Document) -> bool:
    """One branch per row of section 4.3. Anything unknown is denied."""
    if user.tenant != document.tenant or not user.active:
        return False
    if user.role not in ("employee", "manager", "department_admin", "executive", "contractor"):
        return False  # includes security auditors, who read decisions and never documents
    on_project = document.project != "" and document.project in user.projects
    if user.role == "contractor" and not on_project:
        return False

    granted = f"user:{user.id}" in document.granted or any(
        f"group:{group}" in document.granted for group in user.groups
    )
    # A contractor's department is only where they are hosted. It never gives access.
    in_department = user.role != "contractor" and user.department == document.department
    match document.sensitivity:
        case "public_internal":
            return True
        case "department":
            return in_department or on_project
        case "confidential":
            return granted or (in_department and user.role == "manager")
        case "restricted":
            return granted
        case _:
            return False


def load_users(company: Path) -> dict[str, User]:
    data = json.loads(company.read_text(encoding="utf-8"))
    return {
        row["id"]: User(
            id=row["id"],
            tenant=row["tenant"],
            department=row["department"],
            role=row["role"],
            projects=frozenset(row["projects"]),
            groups=frozenset(row["groups"]),
            active=row["status"] == "active",
        )
        for row in data["users"]
    }


def load_documents(labels: Path) -> dict[str, Document]:
    with labels.open(encoding="utf-8", newline="") as file:
        return {
            row["doc_id"]: Document(
                id=row["doc_id"],
                tenant=row["tenant"],
                department=row["owner_department"],
                project=row["project"],
                sensitivity=row["sensitivity"],
                granted=frozenset(row["grants"].split()),
            )
            for row in csv.DictReader(file)
        }
