"""The few OpenFGA calls the application needs. Every read uses its strongest consistency (S6)."""

import json
import socket
from collections.abc import Iterable, Iterator, Sequence
from itertools import batched
from pathlib import Path
from typing import Any, Self

import httpx2

from secure_rag.auth.policy import Tuple, user_principals

TIMEOUT_SECONDS = 5
CONSISTENT = {"consistency": "HIGHER_CONSISTENCY"}
CHECKS_PER_BATCH = 50  # OpenFGA's default limit
WRITES_PER_CALL = 100  # OpenFGA's limit


class PermissionsUnavailable(Exception):
    """No decision could be made, so nothing may be shown (S2)."""


class OpenFGA:
    def __init__(self, url: str, api_key: str, store: str) -> None:
        # trust_env=False: permission checks must not be routed through a proxy.
        self._client = httpx2.Client(
            base_url=url,
            headers={"Authorization": f"Bearer {api_key}"},
            timeout=TIMEOUT_SECONDS,
            trust_env=False,
            # Without this, the system holds back each request body for about 40 ms.
            transport=httpx2.HTTPTransport(
                socket_options=[(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)]
            ),
        )
        self._store_name = store
        self._ids: tuple[str, str] | None = None

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self._client.close()

    def _send(self, method: str, path: str, **arguments: Any) -> Any:
        try:
            response = self._client.request(method, path, **arguments)
            response.raise_for_status()
            return response.json()
        except (httpx2.HTTPError, ValueError) as error:
            # Type only: a rejected request can echo user and document IDs.
            raise PermissionsUnavailable(type(error).__name__) from None

    def _find_store(self) -> str | None:
        stores = self._send("GET", "/stores", params={"name": self._store_name})["stores"]
        if len(stores) > 1:
            raise PermissionsUnavailable("more than one store has this name")
        return stores[0]["id"] if stores else None

    def _models(self, store: str) -> list[Any]:
        path = f"/stores/{store}/authorization-models"
        models: list[Any] = self._send("GET", path, params={"page_size": 1})["authorization_models"]
        return models

    def setup(self, model_file: Path) -> None:
        """Create the store if needed and make the file's model the newest one."""
        model = json.loads(model_file.read_text(encoding="utf-8"))
        store = self._find_store()
        if store is None:
            store = self._send("POST", "/stores", json={"name": self._store_name})["id"]
        newest = self._models(store)
        if not newest or not _same(newest[0], model):
            self._send("POST", f"/stores/{store}/authorization-models", json=model)
        self._ids = None

    def _call(self, action: str, body: dict[str, Any], pinned: bool = True) -> Any:
        if self._ids is None:
            store = self._find_store()
            models = self._models(store) if store else []
            if store is None or not models:
                raise PermissionsUnavailable("the store has not been set up")
            self._ids = store, models[0]["id"]
        store, model = self._ids
        if pinned:
            body = {**body, "authorization_model_id": model}
        return self._send("POST", f"/stores/{store}/{action}", json=body)

    def write(self, tuples: Iterable[Tuple]) -> None:
        for batch in batched(tuples, WRITES_PER_CALL, strict=False):
            keys = [t._asdict() for t in batch]
            self._call("write", {"writes": {"tuple_keys": keys, "on_duplicate": "ignore"}})

    def delete(self, tuples: Iterable[Tuple]) -> None:
        for batch in batched(tuples, WRITES_PER_CALL, strict=False):
            keys = [t._asdict() for t in batch]
            self._call("write", {"deletes": {"tuple_keys": keys, "on_missing": "ignore"}})

    def principals(self, user: str, tenant: str) -> set[str]:
        """What the user belongs to right now, as `document_acl` principals."""
        memberships = [
            membership
            for kind in ("tenant", "department", "project", "group")
            for membership in self._read(user=f"user:{user}", object=f"{kind}:")
        ]
        return user_principals(user, tenant, memberships)

    def tuples_of(self, document: str) -> list[Tuple]:
        """Everything OpenFGA holds about one document."""
        return list(self._read(object=f"document:{document}"))

    def belongs(self, holder: str, tenant: str) -> bool:
        """Whether `user:<id>` or `group:<id>` can hold a grant in this tenant."""
        if holder.startswith("group:"):
            return any(self._read(user=f"tenant:{tenant}", relation="tenant", object=holder))
        found = self._read(user=holder, object=f"tenant:{tenant}")
        return any(t.relation in ("employee", "contractor") for t in found)

    def is_auditor(self, user: str, tenant: str) -> bool:
        found = self._read(user=f"user:{user}", relation="auditor", object=f"tenant:{tenant}")
        return any(found)

    def manages(self, user: str, tenant: str) -> list[str]:
        """The departments of this tenant that the user administers."""
        held = self._read(user=f"user:{user}", object="department:")
        prefix = f"department:{tenant}/"
        return sorted(
            t.object.removeprefix(prefix)
            for t in held
            if t.relation == "admin" and t.object.startswith(prefix)
        )

    def holders(self, tenant: str) -> list[str]:
        """Every user and group of the tenant that can hold a grant."""
        people = self._read(object=f"tenant:{tenant}")
        groups = self._read(user=f"tenant:{tenant}", relation="tenant", object="group:")
        return sorted(
            [t.user for t in people if t.relation in ("employee", "contractor")]
            + [t.object for t in groups]
        )

    def _read(self, **key: str) -> Iterator[Tuple]:
        body: dict[str, Any] = {"tuple_key": key, "page_size": 100, **CONSISTENT}
        while True:
            page = self._call("read", body, pinned=False)
            for found in page["tuples"]:
                yield Tuple(*(found["key"][field] for field in Tuple._fields))
            if not page.get("continuation_token"):
                return
            body["continuation_token"] = page["continuation_token"]

    def readable(self, user: str, documents: Iterable[str]) -> set[str]:
        """The documents the user may read right now. Anything but a clear yes is a no."""
        allowed: set[str] = set()
        for batch in batched(sorted(set(documents)), CHECKS_PER_BATCH, strict=False):
            allowed |= self._check(user, "can_read", batch)
        return allowed

    def can_share(self, user: str, document: str) -> bool:
        """Whether the user may change who this document is granted to."""
        return bool(self._check(user, "can_share", [document]))

    def can_delete(self, user: str, document: str) -> bool:
        return bool(self._check(user, "can_delete", [document]))

    def _check(self, user: str, relation: str, documents: Sequence[str]) -> set[str]:
        checks = [
            {
                "tuple_key": {
                    "user": f"user:{user}",
                    "relation": relation,
                    "object": f"document:{document}",
                },
                "correlation_id": str(number),
            }
            for number, document in enumerate(documents)
        ]
        result = self._call("batch-check", {"checks": checks, **CONSISTENT}).get("result", {})
        return {
            document
            for number, document in enumerate(documents)
            if result.get(str(number), {}).get("allowed") is True
            and not result[str(number)].get("error")
        }


def _same(stored: Any, model: Any) -> bool:
    """Compare models without the ID and the empty fields that the server adds."""
    keys = ("schema_version", "type_definitions")
    return bool(_strip({k: stored.get(k) for k in keys}) == _strip({k: model[k] for k in keys}))


def _strip(value: Any) -> Any:
    if isinstance(value, dict):
        kept = {k: _strip(v) for k, v in value.items() if v is not None and v != ""}
        return {k: v for k, v in kept.items() if v not in ({}, []) or k == "this"}
    if isinstance(value, list):
        return [_strip(item) for item in value]
    return value
