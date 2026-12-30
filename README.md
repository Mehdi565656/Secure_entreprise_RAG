# Secure Enterprise RAG

An assistant that answers questions over internal documents, where permissions are enforced in code and in the database, never by the language model. It is measured against a plain RAG baseline.

**Status:** M7 (final evaluation, see the [results](reports/final/results.md)). The API checks who is asking and what they may read before any text reaches a model. Department admins can grant and revoke access, and an earlier answer is reused only while every document behind it may still be read. Uploaded files are opened in a container without a network, and every answer is checked before anyone sees it. People sign in through the browser to ask questions, open the sources, manage access and, as an auditor, read the audit log. The plain system without security, called B0, exists only for comparison.

## Run it

You need Docker with Compose, [uv](https://docs.astral.sh/uv/), Git and, optionally, Make.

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

`make setup` writes random secrets to `.env`, which Git ignores. If `.env` exists, it only adds missing settings. The database stores its passwords on first start, so if you replace `.env`, also run `docker compose down --volumes`. **That deletes the local database.**

`make data` downloads 1.4 GB the first time, and `make attacks` 1.9 GB. The tests need neither, but they need Docker.

## Try it

1. Install [Ollama](https://ollama.com/download), start it and run `ollama pull qwen3.5:4b`. To use another model, change the `LLM_` settings in `.env`.
2. Run `make up`, `make data` and `make demo`. The first `make demo` takes about 5 minutes.
3. Open <http://127.0.0.1:8000> and sign in with one of these names. The password of every demo account is `DEMO_PASSWORD` in `.env`.

| Name | Try |
|---|---|
| `redwood-hr-manager` | "What is the salary band of a senior engineer?" gives an answer with its source |
| `redwood-eng-1` | The same question gives "not enough information". "What is the weekly on-call allowance?" gives 320 euros |
| `redwood-support-1` | The on-call question gives 180 euros |
| `redwood-eng-admin` | Under "Manage access", revoke the grants of "Engineering on-call allowance". `redwood-eng-1` no longer gets that answer |
| `redwood-auditor` | The audit log, without any question, title or text |

`data/permissions/company.json` lists all 25 accounts. Running `make demo` again puts the grants back.

## Score the baseline

1. Set up Ollama as above.
2. Run `make eval-up`, `make data`, `make ingest` and `make eval`. The first run downloads 1.2 GB of search models.

Scores go to `reports/B0-<profile>/summary.json`, and each answer to `results.jsonl` beside it.

`make lint` and `make audit` run the remaining CI checks. The other commands in the plan arrive with the milestones that need them.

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

- [Project plan](SECURE_RAG_PLAN.md)
- [Data: sources, licences and labels](data/README.md)
- [Threat model](docs/threat-model.md)
- [Decisions](docs/decisions.md)
