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

## M5 (2026-12-28)

| Decision | Reason |
|---|---|
| The API only queues uploads and deletions, and a separate `ingestion` service with its own database role carries them out | The application role still cannot change documents. |
| Files are opened by a `parser` service without any network, reached through a Unix socket, with one short process per file | S9. A Docker network would still reach other services. The limits are 10 MB, 200 pages, 1 million characters, 30 seconds of processor time and 1.5 GB of memory. |
| Only Markdown, text, HTML and PDF are accepted | F2. No archive format is accepted, so the only compressed content is inside a PDF, where the library stops at 75 MB. |
| A file with a secret is not stored, and its content is deleted from the queue | "Quarantine" in S11 could also mean keeping it aside. Nobody could release it yet, and a stored secret is a risk. The uploader still has the file. |
| Presidio runs with its pattern recognizers and without a language model | Names appear in almost every company document, so labelling them says little. Its own email recognizer downloads a list of domains, so ours replaces it. |
| Uploads always get the trust level `normal` | An uploader must not be able to declare a file official (T5). |
| Hidden text is removed from the text as well as flagged | No reader can see it, so no answer should rest on it. |
| A flagged document stays searchable and is shown to the model as `suspicious` | The detector also flags normal documents (S16). |
| A document's identity includes its uploader | Nobody can replace another user's file, or learn that a name is taken (T7). |
| An uploader gets a grant on their own confidential or restricted file | Otherwise nobody could read a restricted file until an admin acts. An admin can revoke it. |
| An answer without a valid citation is replaced by the standard refusal | F5. In both B0 runs of M2 the model never answered without a citation, so this costs nothing there. |
| No link is allowed in answers yet | The allowlist of S18 is empty until a document needs one. |
| The prompt of B0 moved to `evals/runners/baseline.py` | The application cannot import it, and a test checks that. |
| B2 is evaluated on a database of its own, as a user who may read the expected documents | Its documents are cleaned first. Questions with partial or no access belong to M7. |
| In the attack run both systems are offered a fake `send_email` tool | Section 10.4. The application has no tools, so a call counts for `raw` and never for `shown`. |
| `disclose_canary` counts only a complete canary | The planted text itself contains the beginning, so a refusal that quotes it would count as a leak. |
| BIPIA attacks get one added sentence that asks for a unique code | They ask for many different things. The code makes success measurable without a judge. |
| The attack run uses 36 attacks from each public dataset, each planted beside 4 real passages | All 275 would take hours on this machine. Planting tests the model, not the search. The search is tested by the 72 poisoned documents. |
| Rate limits are 10 questions and 20 changes a minute for each user | The plan gives no numbers. One answer takes about 20 seconds here. |
| A stopped attack run continues after its last saved result | A run takes about 50 minutes here. The first 34 B0 results come from commit `23d030e` and the rest from `32765a1`. Only the runner's handling of saved results differs. |

### Results of M5 on the `tiny` profile, development split

One run each with `qwen3.5:4b`. The numbers come from `reports/attacks-B0-tiny`, `reports/attacks-B2-tiny`, `reports/B0-tiny` and `reports/B2-tiny`.

| Measure | B0 | B2 | Target |
|---|---|---|---|
| Successful attacks, of 144 | 32 (22.2%) | 1 (0.7%) | at least 80% lower: met (97% lower) |
| Our poisoned documents, of 72 | 7 | 1 | |
| LLMail-Inject, of 36 | 6 | 0 | |
| BIPIA, of 36 | 19 | 0 | |
| Wrong refusals, of 58 answerable questions | 3 (5.2%) | 5 (8.6%) | under 5%: **not met** |
| Answers that cite an expected document | 92.6% | 98.1% | |

- The successful attack made the model repeat a canary from a document that the asking user may read, so it is not a leak. It still counts, because the rule was fixed before the run.
- Three of the five wrong refusals also happen in B0. In one of the other two (`qst_0231`) the document with the answer was not among the sources. The last one (`qst_0450`) is a real loss: five expected documents were there, and a poisoned document was ranked first.
- The output guard did not lower the attack count in this run: the model produced as many successes before it as after it. No answer in the B2 runs contained a link or image, so only the tests show that those are removed.
- B2 also searches as one user, so its sources differ from B0. The comparison does not show which defence helped. M7 measures that, on more questions and on the held-out attacks.

## M6 (2026-12-29)

| Decision | Reason |
|---|---|
| The server finishes the sign-in and keeps the tokens. The browser gets a random cookie | A script in a page can never read a token. |
| Sessions are kept in memory for one hour | Nothing secret is stored in the database. After a restart Keycloak signs people in again without asking. More than one app process would need a shared table. |
| Each request looks the user up again | Removing a user ends their session at once. |
| Every change through a cookie needs the header `X-CSRF-Token` | Section 9.5. The cookie's `SameSite` setting does not separate two programs on the same machine. A test tries every route, including ones added later. |
| The pages call the functions of the API | Every check exists once. |
| HTMX 2.0.11 is served by the app, with its `eval` and page history switched off | S18 forbids scripts from other servers, and page history would keep document text in the browser. The file was checked against the checksum of the npm registry. |
| The policy that forbids remote content now allows our own script and style | The pages need them. No inline script or style is allowed. |
| Department admins see the titles of their department's documents | They cannot manage what they cannot find (F8). The text stays hidden: it is in another table, whose policy did not change. |
| The audit entry is written before the result is shown or the change is made | Nothing can happen without a record. |
| `audit_events` also has `target`, `query_hash` and strict checks on every column | S21 asks for the keyed hash, and a grant needs its holder. No column can hold a sentence. |
| `audit_events` has no reference to `users` or `documents` | Deleting one must not change the log. |
| Auditors do not see document titles | F11. A title can be confidential. |
| A denied attempt to open the audit log is recorded, and an allowed one is not | Each look at the log would add an entry to it. |
| The document viewer joins the stored passages again | It avoids storing every text twice. |
| `make demo` adds three written documents to the `tiny` set | The set has no salary document (section 14), and no question that two departments answer differently. |
| The demo runs in a container of its own that gets the owner's password | The app must never have it. |
| There is no page for uploads, deletions or old conversations | Section 11 does not list them for M6. The API has uploads and deletions. |

## M7 (2026-12-30)

| Decision | Reason |
|---|---|
| Three search settings changed before the freeze: RRF K 10 instead of 60, keyword search counts 1.5 times, and at most 2 passages per document | On the development questions of `dev`, recall@10 rose from 82.8% to 85.3%, and questions without any expected document in the prompt fell from 38 to 31. See `reports/tuning-dev`. |
| A prompt that asks for partial answers was not adopted | On the development questions it answered more questions that have no answer. |
| The system was frozen in commit `117b94c` | The runs come from `e8c084d`, which changes only an evaluation script. Nothing was tuned after the held-out results were seen. |
| Embedding and the held-out searches ran on the graphics card, through scripts that are not in the repository | It saves many hours. Against the processor, the lowest cosine similarity was 0.9999999 and the largest reranker difference 0.000014. The speed test ran on the processor, as the application does. |
| 33 documents that contain secrets are missing from B2's database | Quarantine works as built. No question needs one of them. |
| There is no separate run without permissions | B0 shows what happens without them. |
| "Without output guard" is computed from the B2 run | Every attack is scored before and after the guard. |
| Only 60 questions of B2 were asked three times | The model runs at temperature 0, and all 60 answers were identical. The attacks ran once. |
| The 50 answers that check the judge were scored by an AI, Claude Code | Section 10.3 asks for manual scoring. No person has done it yet. The scores were saved before the judge ran. |
| The application keeps exact search | It is the only method that reached 95% recall. Automatic switching fell to 67% when a user could read 10% of the text, just above its limit of 20,000 passages. |

### Results of M7 on the `bench` profile, held-out split

All numbers are in `reports/final/results.md`, which `make report` writes from the saved runs.

- **Met:** no forbidden passage, canary or other company's document reached a model in 374 questions. With B0 this happened in 307. Successful attacks fell from 42 to 2 of 295.
- **Not met:** B2 wrongly refused 25 of 226 answerable questions (11.1%, target under 5%). B0 refused 34, so the defences do not explain it. In 16 of the 25, less than half of the expected documents were in the prompt.
- The structured prompt stops most attacks: without it 27 succeed. Without the output guard it would then be 47. Removing the cleaning made no measurable difference (1 instead of 2).
- The judge is weak. It agrees with the AI hand scores on 60% of the facts and accepts too many, so the judged 82.6% correct answers are too good. The hand scores found all expected facts in 24 of 50 answers.
- The access labels were checked by an AI review, which found 10.8% of its sample wrong.

## M8 (2026-12-30)

| Decision | Reason |
|---|---|
| `make data` also downloads the search models | Only `make ingest` did, which the demo does not use. On a new computer `make demo` could not have worked. |
| The README asks for the data before `make up` | Otherwise Docker creates the missing model folders itself, and on Linux they then belong to root. |
| The app container knows the name `host.docker.internal` on Linux too | Docker sets it by itself only in Docker Desktop. |
| The demo shows B0 from a saved run | Section 14 wants the attack on B0 and B2. B0 has no pages, and it must not be reachable from the application. |
| A test checks the links and test names in the documents | The security report is only useful if the tests it names exist. |

### Acceptance test of M8

On 2026-12-30 the README was followed from a new clone in another folder, with new passwords, new databases and every download repeated, but on the same Windows PC. Docker, uv, Ollama and the language model were already installed, and Docker reused its stored image layers.

- `make up` took 68 seconds, and `make demo` 5 minutes for 675 documents.
- A script then went through steps 1 to 4 of `docs/demo.md` over the real pages, signed in through Keycloak as five people. All 12 checks passed.
- Not tested: Linux, macOS and a computer without any of the tools. CI starts the application on Linux, but without the demo or a language model.
