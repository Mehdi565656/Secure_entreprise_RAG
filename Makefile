PROFILE ?= tiny
SYSTEM ?= B0

.PHONY: setup up down demo data attacks eval-up ingest eval attack heldout judge filters latency report check lint test test-security audit

setup:
	bash scripts/setup-env.sh
	uv sync --locked

up:
	docker compose up --build --wait --wait-timeout 300

down:
	docker compose down

demo:
	docker compose --profile demo run --rm --build demo

data:
	uv run --locked python -m evals.datasets.build $(PROFILE)

attacks:
	uv run --locked python -m evals.datasets.attacks

eval-up:
	docker compose --profile eval up --wait eval-postgres eval-openfga

ingest:
	uv run --locked python -m evals.runners.run ingest $(PROFILE) --system $(SYSTEM)

eval:
	uv run --locked python -m evals.runners.run eval $(PROFILE) --system $(SYSTEM)

attack:
	uv run --locked python -m evals.runners.attacks $(PROFILE) --system $(SYSTEM)

heldout:
	uv run --locked python -m evals.runners.heldout search bench --system $(SYSTEM)
	uv run --locked python -m evals.runners.heldout answer bench --system $(SYSTEM)
	uv run --locked python -m evals.runners.attacks bench --system $(SYSTEM) --split held_out

judge:
	uv run --locked python -m evals.runners.judge bench --system $(SYSTEM)

filters:
	uv run --locked python -m evals.runners.filters bench

latency:
	uv run --locked python -m evals.runners.heldout latency bench --system $(SYSTEM)

report:
	uv run --locked python -m evals.report

check:
	uv run --locked python -m evals.runners.run check $(PROFILE)

lint:
	uv run --locked ruff check .
	uv run --locked ruff format --check .
	uv run --locked mypy

test:
	uv run --locked pytest

test-security:
	uv run --locked pytest tests/security

audit:
	uv export --locked --no-emit-project --format requirements-txt -o /tmp/secure-rag-requirements.txt -q
	uv run --locked pip-audit --disable-pip --require-hashes -r /tmp/secure-rag-requirements.txt
