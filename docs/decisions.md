# Decisions

Differences from `SECURE_RAG_PLAN.md`, and choices the plan left open.

## Changes to the plan (2026-12-25)

- **Live permission check before reranking.** The plan reranked first, so a stale `document_acl` projection could have sent revoked text to the reranker. Candidates are now checked before reranking, and the final documents again before the prompt is built.
- **Same notice on every answer.** A "may be incomplete" message shown only for partial access would reveal that hidden documents exist (T7). The application now adds one fixed notice to every response.
- **Security auditor role.** F11 needs an auditor, but section 4.1 did not define one. The role gives access to its own tenant's audit view and to no documents.

## M0 (2026-12-25)

| Decision | Reason |
|---|---|
| Python 3.13 | The plan allows 3.12 or later. |
| pgvector 1.0.0 on PostgreSQL 18 | Current stable release, and the plan asks for 0.8 or later. See the warning below. |
| `httpx2` as the HTTP client | Starlette's test client now deprecates `httpx` in favour of it. |
| OpenFGA has its own database and role in the same PostgreSQL server | Permissions survive a restart, and neither role can connect to the other's database. |
| The restricted application role exists from the first start | S3 needs it in M3. Adding it later would mean recreating local databases. |
| OpenFGA requires an API key, and its playground is off | It is the source of truth for permissions. |
| Keycloak runs in development mode with its embedded database | Nothing is stored in it yet. M3 must replace this when it adds the realm. |
| Only the app port is published, on `127.0.0.1` | Nothing else needs to be reachable from the host yet. M3 must publish Keycloak for browser sign-in. |
| FastAPI's built-in API docs are disabled | They load scripts from a CDN, which conflicts with S18. |
| SQLAlchemy, Alembic, Ollama and the test libraries Hypothesis and Testcontainers are not installed yet | Nothing uses them in M0. Each arrives with the first milestone that does. |

### Warning for the permission experiment (sections 9.4 and 10.5)

pgvector 1.0.0 [turns on iterative scans for HNSW by default](https://github.com/pgvector/pgvector/blob/v1.0.0/CHANGELOG.md). "HNSW with default settings" and "HNSW with iterative scans" would therefore measure the same thing. The experiment must set `hnsw.iterative_scan` explicitly in both cases, and use `off` for the first.

## M1 (2026-12-27)

| Decision | Reason |
|---|---|
| `tiny` has 60 questions, all from the development half | All 500 questions need 722 gold documents, which do not fit in 500. Tests also must not touch held-out questions. |
| `dev` and `bench` have all 500 questions, marked `development` or `held_out` | The split is made once, by question type, so later milestones cannot tune on the wrong half. |
| Tenant B and the poisoned documents are added on top of the profile size | `tiny` is 500 company documents, plus 100 for tenant B and 72 poisoned. |
| Canaries go into the project's copy of a document and add no second copy | A duplicate of a gold document would look like a wrong search result. The downloaded file is unchanged. Gold documents come first, because questions are most likely to retrieve them. |
| Only OrgForge's 4,966 real documents are used | Its other 17,564 rows are simulator event records. |
| The first document wins when an ID is repeated | EnterpriseRAG-Bench gives 4 IDs to two different documents each. One is a gold document (`qst_0413`), where both are versions of the same ticket. |
| 280 of the 500 held-out LLMail attacks were detected in the original challenge | Only 220 unique Phase 2 attacks beat every defense. The rest still made the model send the right email, but a detector caught them. Each attack records which kind it is. |
| Department admins cannot read `confidential` documents by role | Section 4.3 names only managers. An admin needs a grant, like anyone else. |
| Contractors can read a `public_internal` document of their own project | Section 4.3 excludes them from company-wide documents, and lets them see their projects. A grant alone never gives a contractor access outside those projects. |
| The user with no access is a contractor without projects | This needs no extra role. |
| The company is a hand-written file, not generated | 25 users are easier to read and check that way, and it cannot vary between runs. |
| `pyarrow` reads the datasets, not the `datasets` library | Two Parquet files do not need it. `pyarrow` and Hypothesis are development dependencies, so the app image is unchanged. |
| The label review was done by Claude Code | The plan asks for a manual review. A person should check `data/permissions/label-review.csv` before the final report relies on the 10.8% error rate. |
