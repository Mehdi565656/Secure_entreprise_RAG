FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM python:3.13-slim
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy PYTHONUNBUFFERED=1
WORKDIR /app
COPY pyproject.toml uv.lock .python-version ./
RUN uv sync --locked --no-dev --no-install-project
COPY src ./src
RUN uv sync --locked --no-dev --no-editable
COPY migrations ./migrations
COPY policies ./policies
# The parser's socket. A new volume mounted here takes over this owner.
RUN install -d -o 10001 /run/parser
USER 10001
CMD ["/app/.venv/bin/uvicorn", "secure_rag.api.main:app", "--host", "0.0.0.0", "--port", "8000"]
