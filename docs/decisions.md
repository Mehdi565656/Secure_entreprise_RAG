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
| The label review was done by Claude Code | It found 13 of 120 labels implausible (10.8%). The project owner then accepted the labels as a whole (2026-12-27), but no answers for single documents were saved. The final report must say that the 10.8% comes from an AI review. |

## M2 (2026-12-27)

| Decision | Reason |
|---|---|
| B0 has its own PostgreSQL container and is started only by `make eval-up` | Section 10.1 requires that insecure modes cannot be reached from production. The app has no route to B0 and no connection to its data. |
| B0 searches both companies' documents together | It is the plain system without permissions that the others are compared with. |
| Vector search is exact, without an HNSW index | It is the recall reference of section 9.4 and gives the same result every time. Section 10.5 adds the index and compares the methods. |
| Full-text search matches any word of the question | Requiring every word of a full sentence finds almost nothing. |
| The models run on the processor with ONNX Runtime | It needs far less space than PyTorch, and leaves the 4 GB graphics card to the language model. |
| ONNX Runtime's telemetry is switched off in `secure_rag/__init__.py` | Its official builds send usage events to Microsoft by default. A security test checks that the setting is in place before the library loads. |
| Titles are cut to 400 characters when a document is loaded | In 23 `dev` documents the dataset repeats the whole text as the title. Every chunk carries its title, so the prompt no longer fitted the model. Real titles have at most 369 characters. |
| Chunks are cut between words | `tokenizers` 1.0 no longer reports where a token sits in the text. Token counts of whole words add up exactly. |
| Only Markdown, text and dataset records can be loaded | HTML and PDF must be parsed in a restricted worker (S9), which is part of M5. |
| The language model is Qwen 3.5 4B through Ollama | The project owner chose a free local model. With an 8,192-token context, about half of it fits on the 4 GB graphics card and the rest runs on the processor. Its weights cannot change between runs. An Anthropic adapter exists but has only been tested against a stand-in. |
| Answers are scored by word overlap with `answer_facts`, not for correctness | An LLM judge must first be checked against 50 manually scored answers (section 10.3). That belongs to M7. |
| Scores use the development questions only, from one run | Held-out questions wait for M7, which also repeats each run three times. |
| `documents.status` and the ACL, outbox, conversation and audit tables do not exist yet | Nothing uses them. Each arrives with its milestone. |

## M3 (2026-12-28)

| Decision | Reason |
|---|---|
| A user's memberships become named principals, and `document_acl` lists the principals of each document | One comparison decides access in the database. A contractor's grant counts only on their own project, so it is stored as a pair, such as `group:x project:y`. |
| `document_acl` is derived from the OpenFGA tuples, not from the labels | OpenFGA stays the source of truth (S5). |
| `document_acl.policy_version`, removing old tuples, and the outbox are left to M4 | M3 only adds permissions. Nothing reads a version yet. |
| The policies on `documents` and `chunks` read `document_acl` under its own policy | The rule about principals exists once. |
| A test runs every row of section 4.3 through OpenFGA, and `make check` compares all documents of a profile with the oracle | The oracle shares no code with either layer. |
| `model.json` is generated from `model.fga` and committed | The server accepts only JSON. A test generates it again and compares. |
| `POST /api/chat` and `GET /api/documents/{id}` accept a Bearer token | Section 13 needs both to test identity claims and exact IDs. The browser sign-in, and CSRF protection with it, comes with the pages in M6. The Keycloak client already requires PKCE. |
| The tenant is a Keycloak user attribute that only administrators can edit | It goes into the token, so a user must not be able to change it. |
| A valid token also needs an active row in `users` for the same tenant | Removing a user works at once, not when the token expires. |
| Every failed service gives the same 503 without documents | S2. The log holds only the type of the error. |
| Database roles are created by a service that runs at every start | The first-run script does not run on a database that already exists. |
| A `setup` service creates the tables and the permission model | The app never receives the owner's password. |
| Keycloak runs in production mode on PostgreSQL, over HTTP on this machine | It replaces the development mode of M0. A real deployment needs TLS. |
| `make check` uses the baseline's database, but as the restricted application role | The 45,126 embeddings do not have to be made twice. B0 still connects as the owner. |
| B1 has no answer scores yet | The milestone asks for permissions that match the oracle. Section 10.2 needs questions asked as different users, which M7 runs for all systems together. |

## M4 (2026-12-28)

| Decision | Reason |
|---|---|
| OpenFGA is changed during the request, and the outbox row only says which document to copy again | OpenFGA is the source of truth (S5), so a revocation works from the moment it accepts it. The copy always reads the current state, so repeated or reordered rows do no harm. |
| `permission_outbox` has `document_id` and `due_at` instead of `event` | There is only one kind of event. Each change writes one row before it, due after a minute, and one after it, due at once. The first covers a crash in between. |
| A separate `permission-worker` service with its own database role writes `document_acl` | The application role still cannot change permissions in PostgreSQL. The worker cannot read documents. |
| `document_acl` has no `policy_version` | Its use in the plan is the key of an answer cache (S20), and version 1 has no cache. |
| Admin rights are an OpenFGA relation, `can_share`, and give no reading access | Section 4.3 lets only managers and grants open a confidential document. |
| Admins cannot grant access to themselves or to a group they belong to | Otherwise managing a document would amount to reading it. |
| Only `confidential` and `restricted` documents accept grants | The other two rows of section 4.3 have none. |
| Someone who may not manage a document gets the same 404 as for a missing one | F7. |
| Groups now name their tenant in OpenFGA | A grant to an unknown group, or to one of another tenant, can be refused. |
| One row of `messages` holds a question and its answer | Section 7 drops whole turns, so the two are never needed apart. |
| A turn records every document in its prompt, and those behind the earlier turns it was shown | An answer can use a source without citing it, or repeat an earlier answer. |
| `message_sources` has no foreign key to `documents` | Deleting a document would delete the row, and the answer would look as if it had no source. |
| The search uses only the newest question | Earlier turns help the model to understand it. Whether adding them to the search helps must be measured first. |
| There is no endpoint that lists grants or shows old conversations | Section 9.5 has none. M6 builds the pages that need them. |
