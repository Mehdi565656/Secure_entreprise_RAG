"""How users and document labels become OpenFGA tuples, and tuples become `document_acl` rows.

OpenFGA is the source of truth (S5). The projection is derived from its tuples, never from labels.
"""

from collections.abc import Iterable
from typing import NamedTuple


class Tuple(NamedTuple):
    user: str
    relation: str
    object: str


def user_tuples(
    user: str,
    tenant: str,
    department: str,
    role: str,
    projects: Iterable[str],
    groups: Iterable[str],
) -> list[Tuple]:
    """Memberships of one active user. An unknown role gets nothing."""
    who = f"user:{user}"
    if role == "security_auditor":  # reads decisions, never documents
        return [Tuple(who, "auditor", f"tenant:{tenant}")]
    if role == "contractor":  # hosted by a department, but not a member of it
        tuples = [Tuple(who, "contractor", f"tenant:{tenant}")]
    elif role in ("employee", "manager", "department_admin", "executive"):
        tuples = [
            Tuple(who, "employee", f"tenant:{tenant}"),
            Tuple(who, "member", f"department:{tenant}/{department}"),
        ]
        if role == "manager":
            tuples.append(Tuple(who, "manager", f"department:{tenant}/{department}"))
        if role == "department_admin":
            tuples.append(Tuple(who, "admin", f"department:{tenant}/{department}"))
    else:
        return []
    tuples += [Tuple(who, "member", f"project:{project}") for project in projects]
    tuples += [Tuple(who, "member", f"group:{group}") for group in groups]
    return tuples


def document_tuples(
    document_id: str,
    tenant: str,
    department: str,
    project: str | None,
    sensitivity: str,
    grants: Iterable[str],
    uploader: str | None = None,
) -> list[Tuple]:
    """One branch per row of section 4.3. `grants` holds `user:<id>` and `group:<id>`."""
    document = f"document:{document_id}"
    owner = f"department:{tenant}/{department}"
    tuples = [Tuple(f"tenant:{tenant}", "tenant", document), Tuple(owner, "owner", document)]
    if uploader:  # may delete the document, which gives no reading access
        tuples.append(Tuple(f"user:{uploader}", "uploader", document))
    if project:
        tuples.append(Tuple(f"project:{project}", "project", document))
    if sensitivity == "public_internal":
        tuples.append(Tuple(f"tenant:{tenant}", "open_to_tenant", document))
    if sensitivity == "department":
        tuples.append(Tuple(owner, "open_to_department", document))
    if sensitivity in ("public_internal", "department") and project:
        tuples.append(Tuple(f"project:{project}", "open_to_project", document))
    if sensitivity == "confidential":
        tuples.append(Tuple(owner, "open_to_managers", document))
    if sensitivity in ("confidential", "restricted"):
        tuples += [grant_tuple(document_id, grant) for grant in grants]
    return tuples


def grant_tuple(document_id: str, grant: str) -> Tuple:
    holder = f"{grant}#member" if grant.startswith("group:") else grant
    return Tuple(holder, "granted", f"document:{document_id}")


def accepts_grants(tuples: Iterable[Tuple]) -> bool:
    """Section 4.3 has grants for `confidential` and `restricted` documents only."""
    return {t.relation for t in tuples}.isdisjoint({"open_to_tenant", "open_to_department"})


# A principal is a name that a document lists and a user holds. "x project:p" needs both x and
# membership of p. OpenFGA IDs cannot contain spaces, so the two kinds never collide.
def document_principals(tuples: Iterable[Tuple]) -> set[str]:
    """The `document_acl` rows of one document."""
    tuples = list(tuples)
    projects = [t.user for t in tuples if t.relation == "project"]
    principals = set()
    for user, relation, _ in tuples:
        if relation in ("open_to_tenant", "open_to_department", "open_to_project"):
            principals.add(user)
        elif relation == "open_to_managers":
            principals.add(f"managers-of-{user}")
        elif relation == "granted":
            holder = user.removesuffix("#member")
            principals |= {holder, *(f"{holder} {project}" for project in projects)}
    return principals


def user_principals(user: str, tenant: str, memberships: Iterable[Tuple]) -> set[str]:
    """The principals one user holds in one tenant. Empty unless they belong to that tenant."""
    who = f"user:{user}"
    held = {(t.relation, t.object) for t in memberships if t.user == who}
    projects = {o for r, o in held if r == "member" and o.startswith("project:")}
    holders = {who} | {o for r, o in held if r == "member" and o.startswith("group:")}
    principals: set[str] = set()
    if ("employee", f"tenant:{tenant}") in held:
        principals |= {f"tenant:{tenant}"} | projects | holders
        principals |= {o for r, o in held if r == "member" and o.startswith("department:")}
        principals |= {f"managers-of-{o}" for r, o in held if r == "manager"}
    if ("contractor", f"tenant:{tenant}") in held:
        principals |= projects | {
            f"{holder} {project}" for holder in holders for project in projects
        }
    return principals
