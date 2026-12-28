"""The parser service, and the client that calls it (S9).

The service runs in a container without any network. The only way in is a Unix socket in a folder
that it shares with the ingestion worker. Each file gets its own short-lived process.
"""

import subprocess
import sys
from typing import Annotated, Literal

import httpx2
from fastapi import FastAPI, Request
from pydantic import BaseModel, Field

from secure_rag.guards.content import FLAGS
from secure_rag.ingestion.parse import KINDS, MAX_FILE, MAX_TEXT, Rejected

TIMEOUT_SECONDS = 60
UNREADABLE = "The file cannot be read"


class Parsed(BaseModel):
    """What came out of the sandbox is still untrusted, so its shape is checked."""

    text: Annotated[str, Field(max_length=MAX_TEXT)] = ""
    flags: list[Literal["instructions", "hidden_text", "invisible_characters", "personal_data"]] = (
        Field(default=[], max_length=len(FLAGS))
    )
    has_secret: bool = False
    rejected: Annotated[str, Field(max_length=100)] = ""


app = FastAPI(openapi_url=None)


@app.post("/parse/{kind}")
async def parse_file(kind: str, request: Request) -> Parsed:
    data = bytearray()
    async for part in request.stream():
        data += part
        if len(data) > MAX_FILE:
            return Parsed(rejected="The file is too large")
    if kind not in KINDS:
        return Parsed(rejected=UNREADABLE)
    # The worker sends one file at a time, so waiting here blocks nobody.
    return run(kind, bytes(data))


def run(kind: str, data: bytes, timeout: float = TIMEOUT_SECONDS) -> Parsed:
    command = [sys.executable, "-m", "secure_rag.ingestion.parse", kind]
    try:
        done = subprocess.run(  # noqa: S603 - `kind` is one of KINDS
            command, input=data, capture_output=True, timeout=timeout, check=True
        )
        return Parsed.model_validate_json(done.stdout)
    except (subprocess.SubprocessError, ValueError):  # too slow, killed by a limit, or nonsense
        return Parsed(rejected=UNREADABLE)


class Parser:
    def __init__(self, socket: str) -> None:
        self._client = httpx2.Client(
            base_url="http://parser",
            transport=httpx2.HTTPTransport(uds=socket),
            timeout=TIMEOUT_SECONDS + 10,
        )

    def __call__(self, kind: str, data: bytes) -> Parsed:
        response = self._client.post(f"/parse/{kind}", content=data).raise_for_status()
        parsed = Parsed.model_validate_json(response.content)
        if parsed.rejected:
            raise Rejected(parsed.rejected)
        return parsed
