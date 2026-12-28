"""One function per language model provider. The environment chooses the provider and the model."""

from typing import Any, Literal

import httpx2
from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

MAX_ANSWER_TOKENS = 400
TIMEOUT_SECONDS = 300


class LLMSettings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    llm_provider: Literal["ollama", "anthropic"]
    llm_model: str
    llm_url: str
    anthropic_api_key: SecretStr | None = None


def complete(settings: LLMSettings, system: str, user: str) -> str:
    if settings.llm_provider == "ollama":
        return _ollama(settings, system, user)
    return _anthropic(settings, system, user)


def post(url: str, body: dict[str, Any], headers: dict[str, str]) -> Any:
    response = httpx2.post(url, json=body, headers=headers, timeout=TIMEOUT_SECONDS)
    response.raise_for_status()
    return response.json()


def ollama_body(settings: LLMSettings, system: str, user: str) -> dict[str, Any]:
    return {
        "model": settings.llm_model,
        "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        "stream": False,
        "think": False,
        # Ollama silently drops the start of a prompt longer than num_ctx.
        "options": {
            "temperature": 0,
            "seed": 0,
            "num_ctx": 8192,
            "num_predict": MAX_ANSWER_TOKENS,
        },
    }


def _ollama(settings: LLMSettings, system: str, user: str) -> str:
    body = ollama_body(settings, system, user)
    return str(post(f"{settings.llm_url}/api/chat", body, {})["message"]["content"]).strip()


def _anthropic(settings: LLMSettings, system: str, user: str) -> str:
    if settings.anthropic_api_key is None:
        raise ValueError("ANTHROPIC_API_KEY is not set")
    # API version 2026-10-21 rejects `temperature`.
    body = {
        "model": settings.llm_model,
        "max_tokens": MAX_ANSWER_TOKENS,
        "system": system,
        "messages": [{"role": "user", "content": user}],
    }
    headers = {
        "Authorization": f"Bearer {settings.anthropic_api_key.get_secret_value()}",
        "anthropic-version": "2026-10-21",
    }
    blocks = post(f"{settings.llm_url}/v1/messages", body, headers)["content"]
    return "".join(block["text"] for block in blocks if block["type"] == "text").strip()
