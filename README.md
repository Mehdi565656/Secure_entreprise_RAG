# Secure Enterprise RAG

An assistant that answers questions over internal documents, where permissions are enforced in code and in the database, never by the language model. It is measured against a plain RAG baseline.

**Status:** M1 (data). The services start, and the test company, its documents, permissions and attacks can be built. There is no retrieval, sign-in or chat yet.

## Run it

You need Docker with Compose, [uv](https://docs.astral.sh/uv/), Git and, optionally, Make.

| With Make | Without Make (for example Git Bash on Windows) |
|---|---|
| `make setup` | `bash scripts/setup-env.sh`, then `uv sync --locked` |
| `make up` | `docker compose up --build --wait --wait-timeout 300` |
| `make down` | `docker compose down` |
| `make data PROFILE=tiny` | `uv run --locked python -m evals.datasets.build tiny` |
| `make attacks` | `uv run --locked python -m evals.datasets.attacks` |
| `make test` | `uv run --locked pytest` |
| `make test-security` | `uv run --locked pytest tests/security` |

After `make up`, <http://127.0.0.1:8000/health> returns 200 when PostgreSQL, OpenFGA and Keycloak all answer, and 503 when any of them does not. Only this port is published, and only to your own machine.

`make setup` writes random secrets to `.env`, which Git ignores. The database stores its passwords on first start, so if you replace `.env`, also run `docker compose down --volumes`. **That deletes the local database.**

`make data` downloads 1.4 GB the first time, and `make attacks` 1.9 GB. The tests need neither.

`make lint` and `make audit` run the remaining CI checks. The other commands in the plan arrive with the milestones that need them.

## Documents

- [Project plan](SECURE_RAG_PLAN.md)
- [Data: sources, licences and labels](data/README.md)
- [Threat model](docs/threat-model.md)
- [Decisions](docs/decisions.md)
