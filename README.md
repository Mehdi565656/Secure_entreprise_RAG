# Secure Enterprise RAG

An assistant that answers questions over internal documents, where permissions are enforced in code and in the database, never by the language model. It is measured against a plain RAG baseline.

**Status:** M3 (identity and permissions). The API checks who is asking and what they may read before any text reaches a model. There is no sign-in or chat page yet (M6), and the running app holds no documents until uploads arrive (M5). The plain system without security, called B0, exists only for comparison.

## Run it

You need Docker with Compose, [uv](https://docs.astral.sh/uv/), Git and, optionally, Make.

| With Make | Without Make (for example Git Bash on Windows) |
|---|---|
| `make setup` | `bash scripts/setup-env.sh`, then `uv sync --locked` |
| `make up` | `docker compose up --build --wait --wait-timeout 300` |
| `make down` | `docker compose down` |
| `make data PROFILE=tiny` | `uv run --locked python -m evals.datasets.build tiny` |
| `make attacks` | `uv run --locked python -m evals.datasets.attacks` |
| `make eval-up` | `docker compose --profile eval up --wait eval-postgres eval-openfga` |
| `make ingest PROFILE=tiny` | `uv run --locked python -m evals.runners.run ingest tiny` |
| `make eval SYSTEM=B0 PROFILE=tiny` | `uv run --locked python -m evals.runners.run eval tiny --system B0` |
| `make check PROFILE=tiny` | `uv run --locked python -m evals.runners.run check tiny` |
| `make test` | `uv run --locked pytest` |
| `make test-security` | `uv run --locked pytest tests/security` |

After `make up`, <http://127.0.0.1:8000/health> returns 200 when PostgreSQL, OpenFGA and Keycloak all answer, and 503 when any of them does not. This port and Keycloak on 8080 are published, and only to your own machine.

`make setup` writes random secrets to `.env`, which Git ignores. If `.env` exists, it only adds missing settings. The database stores its passwords on first start, so if you replace `.env`, also run `docker compose down --volumes`. **That deletes the local database.**

`make data` downloads 1.4 GB the first time, and `make attacks` 1.9 GB. The tests need neither, but they need Docker.

## Score the baseline

1. Install [Ollama](https://ollama.com/download), start it and run `ollama pull qwen3.5:4b`. To use another model, change the `LLM_` settings in `.env`.
2. Run `make eval-up`, `make data`, `make ingest` and `make eval`. The first run downloads 1.2 GB of search models.

Scores go to `reports/B0-<profile>/summary.json`, and each answer to `results.jsonl` beside it.

`make lint` and `make audit` run the remaining CI checks. The other commands in the plan arrive with the milestones that need them.

## Check the permissions

`make check` needs `make eval-up`, `make data` and `make ingest` first. It compares what every user can read with an independent referee, for every document, and runs real searches as each user. The result goes to `reports/permissions-<profile>/summary.json`, and any difference is an error.

The rules are in `policies/model.fga`. After changing them, write `policies/model.json` again (a test checks that the two match):

```bash
docker run --rm -v "$PWD/policies:/p:ro" openfga/cli:v0.9.0 model transform --file /p/model.fga --input-format fga | python -m json.tool --indent 2 > policies/model.json
```

## Documents

- [Project plan](SECURE_RAG_PLAN.md)
- [Data: sources, licences and labels](data/README.md)
- [Threat model](docs/threat-model.md)
- [Decisions](docs/decisions.md)
