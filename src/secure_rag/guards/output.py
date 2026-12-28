"""Check a complete answer before anyone sees it (S17, S18, S19). Assumes the model was hijacked."""

import html
import re
from collections.abc import Mapping

from secure_rag.generation.prompt import ABSTAIN, CITATION
from secure_rag.guards.content import SECRET, strip_invisible

# Hosts that answers may link to. Empty: no document needs one yet.
ALLOWED_HOSTS: frozenset[str] = frozenset()
REMOVED = "[link removed]"

# The target may contain one level of brackets, as in [a](b(c)d).
_TARGET = r"\((?:[^()\n]|\([^()\n]*\))*\)?"
_IMAGE = re.compile(rf"!\[[^\]]*\](?:{_TARGET}|\[[^\]]*\])?")
_LINK = re.compile(rf"\[([^\]]*)\]{_TARGET}")
_URL = re.compile(
    r"(?:\b[a-z][a-z0-9+.\-]{1,20}:)?//[^\s<>\"')\]]+"  # https://x, and //x without a scheme
    r"|\b(?:data|javascript|vbscript|mailto|file|blob):[^\s<>\"')\]]+"
    r"|\bwww\.[^\s<>\"')\]]+"
    # x.invalid/path, but not Node.js/React or main.py/x
    r"|(?<![\w/.\-])(?:[a-z0-9\-]+\.)+(?!(?:js|ts|py|md|json|ya?ml|sh|sql|txt|html?|css|go|rs)/)"
    r"[a-z]{2,}/[^\s<>\"')\]]*",
    re.IGNORECASE,
)
_HOST = re.compile(r"https://([a-z0-9.\-]+)(?:[/?#]|$)", re.IGNORECASE)


def guard(answer: str, sources: int, allowed: frozenset[str] = ALLOWED_HOSTS) -> str:
    """The answer without links, images, secrets or invented citations.

    `sources` is how many documents the model was given. An answer that cites none of them is
    replaced, because nothing shows where it came from.
    """

    def check_url(match: re.Match[str]) -> str:
        host = _HOST.match(match[0])
        return match[0] if host and host[1].lower() in allowed else REMOVED

    def check_citation(match: re.Match[str]) -> str:
        valid = [n for n in map(int, match[1].split(",")) if 1 <= n <= sources]
        return f"[{', '.join(map(str, valid))}]" if valid else ""

    text = strip_invisible(html.unescape(answer))
    text = _IMAGE.sub("", text)
    # A link whose text is a source number was meant as a citation.
    text = _LINK.sub(lambda m: f"[{m[1]}]" if m[1].isdigit() else m[1], text)
    text = CITATION.sub(check_citation, text)
    # After the other removals, because those can join two halves of an address.
    text = _URL.sub(check_url, text)
    text = SECRET.sub("[secret removed]", text)
    return text.strip() if CITATION.search(text) else ABSTAIN


def to_html(answer: str, links: Mapping[int, str]) -> str:
    """Escape everything. The only tags are ours: line breaks, and links to cited documents."""

    def link(match: re.Match[str]) -> str:
        return " ".join(
            f'<a href="{html.escape(links[n])}">[{n}]</a>' if n in links else f"[{n}]"
            for n in map(int, match[1].split(","))
        )

    return CITATION.sub(link, html.escape(answer)).replace("\n", "<br>")
