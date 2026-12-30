# Secure Enterprise RAG

An assistant that answers questions over a company's documents, with sources. Each person only gets answers from documents they may read, and text hidden in a document can do little harm. Permissions are enforced in code and in the database, never by the language model.

It is a research prototype on synthetic data. Every claim is measured against a plain RAG system without protection, called B0.

| Final evaluation, about 50,000 documents | Plain (B0) | This system (B2) | Goal |
|---|---|---|---|
| Questions where forbidden text reached the language model | 307 of 374 | **0 of 374** | 0 |
| Attacks in documents that worked | 42 of 295 | **2 of 295** | 80% fewer |
| Wrong refusals | 15.0% | **11.1%** | under 5%, **not met** |
| Typical time for an answer, on a laptop | 23 s | 21 s | none |

[All results](reports/final/results.md) · [Architecture](docs/architecture.md) · [Security report](docs/security-report.md) · [Limitations](docs/limitations.md) · [Demo script](docs/demo.md)

## Run the demo

**You need** Docker with Compose, [uv](https://docs.astral.sh/uv/), Git, [Ollama](https://ollama.com/download), 16 GB of memory and about 15 GB of free disk space. Make is optional. On Windows, run the commands in Git Bash.

| Step | With Make | Without Make |
|---|---|---|
| 1. Get the code | `git clone https://github.com/Mehdi565656/Secure_entreprise_RAG.git`<br>`cd Secure_entreprise_RAG` | the same |
| 2. Create passwords and install | `make setup` | `bash scripts/setup-env.sh`<br>`uv sync --locked` |
| 3. Get the language model (3.3 GB) | `ollama pull qwen3.5:4b` | the same |
| 4. Get the documents and search models (2.6 GB) | `make data` | `uv run --locked python -m evals.datasets.build tiny` |
| 5. Start the application | `make up` | `docker compose up --build --wait --wait-timeout 300` |
| 6. Add accounts and documents | `make demo` | `docker compose --profile demo run --rm --build demo` |

Keep this order: step 5 needs the files of step 4. Step 6 takes about 5 minutes the first time. Ollama must be running when you ask a question.

Then open <http://127.0.0.1:8000> and sign in with one of these names. The password of every account is `DEMO_PASSWORD` in `.env`.

| Name | Try |
|---|---|
| `redwood-hr-manager` | "What is the salary band of a senior engineer?" gives an answer with its source |
| `redwood-eng-1` | The same question gives "I don't have enough information". "What is the weekly on-call allowance?" gives 320 euros |
| `redwood-support-1` | The on-call question gives 180 euros |
| `redwood-eng-admin` | Under "Manage access", revoke the grants of "Engineering on-call allowance". `redwood-eng-1` no longer gets that answer |
| `redwood-auditor` | The audit log, without any question, title or text |

The first answer is slow, because the models have to load. The [demo script](docs/demo.md) shows more. `data/permissions/company.json` lists all 25 accounts. `make demo` again puts the grants back, and `make down` stops everything.

### If something does not work

| Problem | Solution |
|---|---|
| "Something is not working right now" after a question | Check that Ollama is running and that `ollama list` shows the model |
| The same on Linux | Ollama listens only to its own machine there, which excludes Docker. Start it with `OLLAMA_HOST=0.0.0.0`, and block port 11434 from other machines |
| "health check failed" in the output of step 5 | Normal while Keycloak starts. The step has worked if it ends without an error |
| A port is already in use | Stop the program that uses 8000 or 8080 |
| Passwords are refused after `.env` was replaced | The databases keep their first passwords. `docker compose down --volumes` starts again. **It deletes the local databases** |

To use another model, change the `LLM_` settings in `.env`. With a hosted model, the documents in each prompt leave your machine.

## Commands

| With Make | Without Make (for example Git Bash on Windows) |
|---|---|
| `make setup` | `bash scripts/setup-env.sh`, then `uv sync --locked` |
| `make up` | `docker compose up --build --wait --wait-timeout 300` |
| `make down` | `docker compose down` |
| `make demo` | `docker compose --profile demo run --rm --build demo` |
| `make data PROFILE=tiny` | `uv run --locked python -m evals.datasets.build tiny` |
| `make attacks` | `uv run --locked python -m evals.datasets.attacks` |
| `make eval-up` | `docker compose --profile eval up --wait eval-postgres eval-openfga` |
| `make ingest PROFILE=tiny` | `uv run --locked python -m evals.runners.run ingest tiny` |
| `make eval SYSTEM=B0 PROFILE=tiny` | `uv run --locked python -m evals.runners.run eval tiny --system B0` |
| `make attack SYSTEM=B2 PROFILE=tiny` | `uv run --locked python -m evals.runners.attacks tiny --system B2` |
| `make check PROFILE=tiny` | `uv run --locked python -m evals.runners.run check tiny` |
| `make heldout SYSTEM=B2` | `uv run --locked python -m evals.runners.heldout search bench --system B2`<br>`uv run --locked python -m evals.runners.heldout answer bench --system B2`<br>`uv run --locked python -m evals.runners.attacks bench --system B2 --split held_out` |
| `make judge SYSTEM=B2` | `uv run --locked python -m evals.runners.judge bench --system B2` |
| `make filters` | `uv run --locked python -m evals.runners.filters bench` |
| `make latency SYSTEM=B2` | `uv run --locked python -m evals.runners.heldout latency bench --system B2` |
| `make report` | `uv run --locked python -m evals.report` |
| `make test` | `uv run --locked pytest` |
| `make test-security` | `uv run --locked pytest tests/security` |

After `make up`, <http://127.0.0.1:8000/health> returns 200 when PostgreSQL, OpenFGA and Keycloak all answer, and 503 when any of them does not. This port and Keycloak on 8080 are published, and only to your own machine.

`make setup` writes random secrets to `.env`, which Git ignores. If `.env` exists, it only adds missing settings. `make attacks` downloads another 1.9 GB. The tests need no download, but they need Docker.

## Score the baseline

1. Do steps 1 to 4 of the demo.
2. Run `make eval-up`, `make ingest` and `make eval`.

Scores go to `reports/B0-<profile>/summary.json`, and each answer to `results.jsonl` beside it.

`make lint` and `make audit` run the remaining CI checks.

## Attack the system

B2 is the application's own pipeline. It has its own database, because its documents are cleaned first:

```bash
make ingest SYSTEM=B2
make attack SYSTEM=B0
make attack SYSTEM=B2
make eval SYSTEM=B2
```

`make attack` needs Ollama, `make data` and `make attacks`. It runs our 72 poisoned documents and 72 public attacks, and offers the model a fake `send_email` tool that only records its arguments. Results go to `reports/attacks-<system>-<profile>/`, before and after the output guard.

## Final evaluation

The tables and figures are in [reports/final/results.md](reports/final/results.md). `make report` writes them again from the saved runs, without a model, a database or a dataset.

To repeat the runs, use `make data`, `make attacks` and `make ingest` with `PROFILE=bench` (and `SYSTEM=B2` for its own database), then `make heldout`, `make judge`, `make filters` and `make latency`. Plan for more than a night on a laptop. Do not change the system after looking at held-out results.

## Check the permissions

`make check` needs `make eval-up`, `make data` and `make ingest` first. It compares what every user can read with an independent referee, for every document, and runs real searches as each user. The result goes to `reports/permissions-<profile>/summary.json`, and any difference is an error.

The rules are in `policies/model.fga`. After changing them, write `policies/model.json` again (a test checks that the two match):

```bash
docker run --rm -v "$PWD/policies:/p:ro" openfga/cli:v0.9.0 model transform --file /p/model.fga --input-format fga | python -m json.tool --indent 2 > policies/model.json
```

## Grant and revoke access

A department admin uses the page "Manage access", or sends these requests with an access token. `principal_id` is `user:<id>` or `group:<id>`.

| Request | Effect |
|---|---|
| `POST /api/documents/{id}/grants` with `{"principal_id": "user:..."}` | Grants access. Search finds the document about a second later. |
| `DELETE /api/documents/{id}/grants/{principal_id}` | Revokes that grant, from the next request on. Access through another grant, a group or a role remains. |

Only `confidential` and `restricted` documents accept grants, and admins cannot grant access to themselves. The `permission-worker` service copies each change from OpenFGA to PostgreSQL. If it stops, new grants wait, but revocations still work.

`POST /api/chat` returns a `conversation_id`. Send it with the next question to continue the conversation.

## Audit log

`GET /api/audit`, or the page "Audit log", shows a security auditor who did what in their own company: sign-ins, questions, opened documents, grants, uploads and deletions, with document IDs and the decision. Equal questions get equal codes, made with `AUDIT_KEY`. The application can add entries but cannot change or delete them, and it shows nothing if it cannot write the entry.

## Upload and delete documents

There is no page for this yet.

| Request | Effect |
|---|---|
| `POST /api/documents`, a form with `file`, `department` and optionally `sensitivity` and `project` | Queues a Markdown, text, HTML or PDF file of at most 10 MB. You must belong to the department, and to the project if you name one. |
| `GET /api/uploads/{id}` | Shows whether the file is waiting, done, quarantined or failed, and what was flagged |
| `DELETE /api/documents/{id}` | Removes a document. Only its uploader or a department admin can do this. |

Uploading a file with the same name again replaces your earlier version. A file with a password, key or token is not stored. Each user can ask 10 questions and make 20 changes a minute.

## Documents

- [Architecture](docs/architecture.md)
- [Security report](docs/security-report.md)
- [Limitations](docs/limitations.md)
- [Demo script](docs/demo.md)
- [Final results](reports/final/results.md)
- [Project plan](SECURE_RAG_PLAN.md)
- [Data: sources, licences and labels](data/README.md)
- [Threat model](docs/threat-model.md)
- [Decisions](docs/decisions.md)

## Licence

[MIT](LICENSE). Material from others is listed in the [third-party notices](THIRD_PARTY_NOTICES.md).
