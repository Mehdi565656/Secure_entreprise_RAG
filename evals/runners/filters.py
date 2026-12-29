"""How permission filters affect vector search (plan sections 9.4 and 10.5).

    python -m evals.runners.filters bench

Made-up principals may read 100% to 0.1% of the chunks, chosen at random or department by
department. Each search runs as the application's role, under the real row-level security. The index
and the principals exist only inside one transaction that is rolled back, so nothing of this can
change another run.
"""

import argparse
import re
import time
from collections.abc import Iterator, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import psycopg

from evals.datasets.common import rank, write_json
from evals.datasets.corpus import PROFILES
from evals.runners.metrics import percentile
from evals.runners.run import EMBEDDER, database_url, development_questions, git
from secure_rag.retrieval.models import Embedder
from secure_rag.retrieval.search import TEXT_SEARCH

Row = dict[str, Any]
VECTOR = re.compile(r"'\[[^\]]*\]'")
TENANT = "redwood"
SHARES = (1.0, 0.5, 0.1, 0.01, 0.001)
QUESTIONS = 100
TOP = 10
# Below this many permitted chunks, `automatic` searches exactly.
FEW = 20_000
APPROXIMATE = "SELECT id FROM chunks ORDER BY embedding <=> %s::vector LIMIT 10"
# The added zero keeps the planner from using the index.
EXACT = "SELECT id FROM chunks ORDER BY (embedding <=> %s::vector) + 0 LIMIT 10"
COUNT = f"SELECT count(*) FROM (SELECT 1 FROM chunks LIMIT {FEW}) c"  # noqa: S608 - a constant


def choose(
    documents: Sequence[tuple[str, str, int]], share: float, pattern: str
) -> tuple[list[str], int]:
    """Documents that hold about this share of the chunks, and how many chunks that is.

    `documents` has the ID, department and number of chunks of each. `department` takes whole
    departments one after the other, and a part of the last one.
    """
    ordered = sorted(
        documents,
        key=lambda d: (rank("department", d[1]) if pattern == "department" else 0, rank(d[0])),
    )
    wanted, taken, ids = share * sum(d[2] for d in documents), 0, []
    for name, _, chunks in ordered:
        if taken >= wanted:
            break
        ids.append(name)
        taken += chunks
    return ids, taken


def plan(connection: psycopg.Connection, query: str, values: Sequence[Any]) -> list[str]:
    rows = connection.execute("EXPLAIN (ANALYZE, BUFFERS) " + query, values)
    return [VECTOR.sub("'[...]'", row[0]) for row in rows]


def measure(
    connection: psycopg.Connection, vectors: Sequence[str], iterative: str, permitted: int
) -> Iterator[Row]:
    def run(query: str, vector: str) -> list[Any]:
        return [row[0] for row in connection.execute(query, (vector,))]

    def index(mode: str) -> None:
        # Without this the planner sorts when few chunks are permitted, which hides the problem.
        connection.execute("SET LOCAL enable_sort = off")
        connection.execute("SELECT set_config('hnsw.iterative_scan', %s, true)", (mode,))

    def exact(vector: str) -> list[Any]:
        connection.execute("SET LOCAL enable_sort = on")
        return run(EXACT, vector)

    def default(vector: str) -> list[Any]:
        index("off")
        return run(APPROXIMATE, vector)

    def iterated(vector: str) -> list[Any]:
        index(iterative)
        return run(APPROXIMATE, vector)

    def automatic(vector: str) -> list[Any]:
        (few,) = connection.execute(COUNT).fetchone() or (0,)
        return exact(vector) if few < FEW else iterated(vector)

    methods = {
        "exact": exact,
        "hnsw": default,
        "hnsw_iterative": iterated,
        "automatic": automatic,
    }
    times: dict[str, list[float]] = {name: [] for name in methods}
    recalls: dict[str, list[float]] = {name: [] for name in methods}
    returned: dict[str, list[int]] = {name: [] for name in methods}
    for method in methods.values():
        method(vectors[0])  # fills the caches
    for vector in vectors:
        reference: set[Any] = set()
        for name, method in methods.items():
            start = time.perf_counter()
            found = method(vector)
            times[name].append(1000 * (time.perf_counter() - start))
            if name == "exact":
                reference = set(found)
            recalls[name].append(len(reference & set(found)) / min(TOP, permitted))
            returned[name].append(len(found))
    for name in methods:
        yield {
            "method": name,
            "recall_at_10": round(sum(recalls[name]) / len(vectors), 4),
            "mean_results": round(sum(returned[name]) / len(vectors), 2),
            "ms_p50": round(percentile(times[name], 0.5), 1),
            "ms_p95": round(percentile(times[name], 0.95), 1),
        }


def run(profile: str) -> None:
    embedder = Embedder(EMBEDDER)
    questions = sorted(
        development_questions(profile), key=lambda q: rank("filters", q["question_id"])
    )[:QUESTIONS]
    vectors = [str(embedder.query(question["question"])) for question in questions]
    rows, plans = [], {}
    with psycopg.connect(database_url(profile)) as connection:
        documents = connection.execute(
            "SELECT d.id::text, d.owner_department, count(*) FROM documents d"
            " JOIN chunks c ON c.document_id = d.id WHERE d.tenant_id = %s GROUP BY d.id",
            (TENANT,),
        ).fetchall()
        total = sum(row[2] for row in documents)
        connection.execute("SET LOCAL maintenance_work_mem = '1GB'")
        # Parallel building needs more shared memory than the container has.
        connection.execute("SET LOCAL max_parallel_maintenance_workers = 0")
        start = time.perf_counter()
        connection.execute("CREATE INDEX ON chunks USING hnsw (embedding vector_cosine_ops)")
        built = time.perf_counter() - start
        print(f"index: {built:.0f} s", flush=True)
        (iterative,) = connection.execute("SHOW hnsw.iterative_scan").fetchone() or ("",)
        (ef_search,) = connection.execute("SHOW hnsw.ef_search").fetchone() or ("",)
        (max_scan,) = connection.execute("SHOW hnsw.max_scan_tuples").fetchone() or ("",)
        cells = [(pattern, share) for pattern in ("random", "department") for share in SHARES]
        permitted = {}
        for pattern, share in cells:
            ids, permitted[pattern, share] = choose(documents, share, pattern)
            connection.execute(
                "INSERT INTO document_acl (tenant_id, document_id, principal_id)"
                " SELECT %s, unnest(%s::uuid[]), %s",
                (TENANT, ids, f"test:{pattern}:{share}"),
            )
        connection.execute("ANALYZE chunks, documents, document_acl")
        connection.execute("SET LOCAL ROLE secure_rag_app")
        for pattern, share in cells:
            connection.execute(
                "SELECT set_config('app.tenant', %s, true),"
                " set_config('app.principals', %s::text[]::text, true)",
                (TENANT, [f"test:{pattern}:{share}"]),
            )
            seen = connection.execute("SELECT count(*) FROM chunks").fetchone()
            if seen != (permitted[pattern, share],):
                raise SystemExit(f"{pattern} {share}: the policy shows {seen} chunks")
            for row in measure(connection, vectors, iterative, permitted[pattern, share]):
                rows.append(
                    {
                        "pattern": pattern,
                        "share": share,
                        "permitted_chunks": permitted[pattern, share],
                        **row,
                    }
                )
                print(rows[-1], flush=True)
            name = f"{pattern} {share}"
            text = (questions[0]["question"], 50)
            plans[f"{name} full-text"] = plan(connection, TEXT_SEARCH, text)
            plans[f"{name} hnsw"] = plan(connection, APPROXIMATE, (vectors[0],))
            connection.execute("SET LOCAL enable_sort = on")
            plans[f"{name} exact"] = plan(connection, EXACT, (vectors[0],))
            plans[f"{name} planner's choice"] = plan(connection, APPROXIMATE, (vectors[0],))
        connection.rollback()
    write_json(
        Path("reports") / f"filters-{profile}" / "summary.json",
        {
            "profile": profile,
            "date": datetime.now(UTC).isoformat(timespec="seconds"),
            "git_commit": git("rev-parse", "HEAD"),
            "uncommitted_changes": bool(git("status", "--porcelain", "--untracked-files=no")),
            "questions": len(vectors),
            "chunks": total,
            "index_seconds": round(built),
            "settings": {
                "ef_search": ef_search,
                "iterative_scan": iterative,
                "max_scan_tuples": max_scan,
                "automatic_below": FEW,
            },
            "results": rows,
            "plans": plans,
        },
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("profile", choices=PROFILES)
    run(parser.parse_args().profile)


if __name__ == "__main__":
    main()
