"""Turn one untrusted file into plain text (F2, S9, S10).

Runs as its own process for each file, started by sandbox.py, so that a file that hangs or fills
the memory takes nothing else down:

    python -m secure_rag.ingestion.parse pdf < file
"""

import io
import json
import sys
from html.parser import HTMLParser

from secure_rag.guards.content import HIDING_STYLE, Inspected, inspect

MAX_FILE = 10_000_000  # bytes
MAX_PAGES = 200
MAX_TEXT = 1_000_000  # characters
CPU_SECONDS = 30
MEMORY = 1_500_000_000
KINDS = {"md": "text", "txt": "text", "html": "html", "htm": "html", "pdf": "pdf"}


class Rejected(Exception):
    """The file cannot be used. The message is one of a few fixed texts, safe to show."""


class _VisibleText(HTMLParser):
    """Keeps the text that a browser would show. Links and attributes are dropped."""

    ACTIVE = frozenset(
        "script style iframe object embed svg template noscript head form select".split()
    )
    VOID = frozenset("area base br col embed hr img input link meta param source track wbr".split())
    BLOCK = frozenset("p div br li tr h1 h2 h3 h4 h5 h6 section article table ul ol pre".split())

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.shown: list[str] = []
        self.hidden: list[str] = []
        self._open: list[tuple[str, str]] = []  # tag, and "shown", "hidden" or "active"

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in self.BLOCK:
            self.shown.append("\n")
        if tag in self.VOID:
            return
        values = dict(attrs)
        state = self._open[-1][1] if self._open else "shown"
        if tag in self.ACTIVE:
            state = "active"
        elif state == "shown" and (
            "hidden" in values or HIDING_STYLE.search((values.get("style") or "") + ";")
        ):
            state = "hidden"
        self._open.append((tag, state))

    def handle_endtag(self, tag: str) -> None:
        for position in range(len(self._open) - 1, -1, -1):
            if self._open[position][0] == tag:
                del self._open[position:]
                break
        if tag in self.BLOCK:
            self.shown.append("\n")

    def handle_data(self, data: str) -> None:
        state = self._open[-1][1] if self._open else "shown"
        if state == "shown":
            self.shown.append(data)
        elif state == "hidden":
            self.hidden.append(data)

    def handle_comment(self, data: str) -> None:
        # Left to `inspect`, which drops comments and only flags those that address the model.
        self.shown.append(f"<!--{data.replace('-->', '')}-->")


def parse(kind: str, data: bytes) -> Inspected:
    if len(data) > MAX_FILE:
        raise Rejected("The file is too large")
    hidden = ""
    if KINDS[kind] == "pdf":
        text = _pdf(data)
    else:
        try:
            text = data.decode("utf-8-sig")
        except UnicodeDecodeError:
            raise Rejected("The file is not UTF-8 text") from None
        if "\0" in text:
            raise Rejected("The file is not UTF-8 text")
        if KINDS[kind] == "html":
            page = _VisibleText()
            page.feed(text)
            page.close()
            text, hidden = "".join(page.shown), "".join(page.hidden)
    if len(text) > MAX_TEXT:
        raise Rejected("The file contains too much text")
    result = inspect(text, hidden)
    if not result.text.strip():
        raise Rejected("The file contains no text")
    return result


def _pdf(data: bytes) -> str:
    # Its own limits stop a stream that unpacks to more than 75 MB.
    from pypdf import PdfReader

    if not data.startswith(b"%PDF-"):
        raise Rejected("The file is not a PDF")
    try:
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            raise Rejected("The PDF is protected by a password")
        if len(reader.pages) > MAX_PAGES:
            raise Rejected("The PDF has too many pages")
        parts, size = [], 0
        for page in reader.pages:
            # shortcut: finds no invisible PDF text, compare with a rendered page if that matters.
            parts.append(page.extract_text())
            size += len(parts[-1])
            if size > MAX_TEXT:
                raise Rejected("The file contains too much text")
    except (Rejected, MemoryError):
        raise
    except Exception:  # damaged files raise many kinds of error
        raise Rejected("The PDF cannot be read") from None
    return "\n".join(parts).replace("\0", "")


def _limit_this_process() -> None:
    if sys.platform != "win32":  # the service runs on Linux, only tests run elsewhere
        import resource

        resource.setrlimit(resource.RLIMIT_CPU, (CPU_SECONDS, CPU_SECONDS))
        resource.setrlimit(resource.RLIMIT_AS, (MEMORY, MEMORY))
        resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))


def main() -> None:
    _limit_this_process()
    try:
        result = parse(sys.argv[1], sys.stdin.buffer.read(MAX_FILE + 1))
        output: dict[str, object] = result._asdict()
    except Rejected as error:
        output = {"rejected": str(error)}
    # ASCII only, so the encoding of the pipe does not matter.
    sys.stdout.write(json.dumps(output))


if __name__ == "__main__":
    main()
