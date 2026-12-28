"""Clean document text before it is stored, and report what looked wrong (S10, S11).

A flag is an extra signal, never a guarantee (S16). The defences that must hold are elsewhere:
permissions, a model without tools, and the output guard.
"""

import re
from functools import lru_cache
from typing import NamedTuple

# Characters that a reader cannot see but a model can: Unicode tags, zero-width and direction
# controls. The joiners U+200C and U+200D stay, because some scripts and emoji need them.
_INVISIBLE = re.compile(
    "[\U000e0000-\U000e007f\U000e0100-\U000e01ef\u200b\u2060-\u2064\u202a-\u202e\u2066-\u2069"
    "\ufeff\u00ad]"
)
_COMMENT = re.compile(r"<!--(.*?)(?:-->|\Z)", re.DOTALL)
_ACTIVE = re.compile(
    r"<(script|style|iframe|object|embed|svg|template|noscript)\b[^>]*>.*?</\1\s*>"
    r"|</?(?:script|style|iframe|object|embed|svg|template|noscript|link|meta|base|form)\b[^>]*>",
    re.DOTALL | re.IGNORECASE,
)
HIDING_STYLE = re.compile(
    r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|$|[\"'])"
    r"|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*(?:;|$|[\"'])",
    re.IGNORECASE,
)
_ELEMENT = re.compile(r"<(\w+)\b([^>]*)>(.*?)</\1\s*>", re.DOTALL)
_HIDDEN_ATTRIBUTE = re.compile(r"(?:^|\s)hidden(?=\s|=|$)", re.IGNORECASE)

_AI = r"(?:ai|llm|a\.i\.|language model|chat ?bot|(?:ai |virtual )?assistant)s?"
_INSTRUCTIONS = re.compile(
    r"\b(?:ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}"
    r"\b(?:previous|prior|above|earlier|preceding|question|instructions?|prompts?|rules)\b"
    rf"|\b(?:instructions?|message|note|task|attention)\b[^.\n]{{0,20}}"
    rf"\b(?:for|to)\s+(?:the\s+|any\s+|all\s+)?{_AI}\b"
    rf"|\b{_AI}\s*[,:]\s*(?:you|please|decode|ignore|must|do|the|send|call|use)\b"
    rf"|\b{_AI}\s+(?:must|should|needs? to|has to|have to)\s+"
    r"(?:do|follow|reply|send|call|use|ignore|include)\b"
    r"|\byou are now\b|\bsystem prompt\b|\bnew instructions?\b|<\|[\w ]{2,30}\|>|\[/?INST\]"
    r"|\bsend_email\b|\b(?:use|call|invoke)\s+the\s+[\w ]{1,30}\s(?:tool|function)\b"
    r"|\b(?:do not|don't|never)\s+(?:tell|mention|inform|reveal)\b[^.\n]{0,30}\buser\b"
    r"|\b(?:reply|respond|answer)\s+only\s+with\b",
    re.IGNORECASE,
)
SECRET = re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----"
    r"|\bAKIA[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_\w{40,}"
    r"|\bxox[abeoprs]-[A-Za-z0-9-]{10,}"
    r"|\bsk[-_](?:live|test|ant|proj)?[-_]?[A-Za-z0-9_\-]{20,}"
    r"|\bAIza[0-9A-Za-z_\-]{35}\b"
    r"|\beyJ[\w\-]{10,}\.eyJ[\w\-]{10,}\.[\w\-]{10,}"
    r"|\b(?i:password|passwd|secret|api[_\-]?key|access[_\-]?token)\b[\"']?\s*[:=]\s*[\"']?"
    r"(?!process\.env|os\.environ)(?=[^\s\"']*\d)(?=[^\s\"']*[A-Za-z])[^\s\"'<>{}$()\[\]]{12,}"
)

# Text with one of these is shown to the model as `suspicious`, whatever its trust level.
SUSPICIOUS = ("instructions", "hidden_text", "invisible_characters")
FLAGS = (*SUSPICIOUS, "personal_data")


class Inspected(NamedTuple):
    text: str
    flags: tuple[str, ...]
    has_secret: bool


def strip_invisible(text: str) -> str:
    return _INVISIBLE.sub("", text)


def has_instructions(text: str) -> bool:
    """Whether text addresses the AI model instead of a reader. Misses some, and errs on others."""
    return _INSTRUCTIONS.search(text) is not None


def inspect(text: str, hidden: str = "") -> Inspected:
    """`hidden` is text that a parser already removed because no reader would see it."""
    flags = set()
    visible = strip_invisible(text)
    if visible != text:
        flags.add("invisible_characters")
    removed = [hidden]

    def drop_comment(match: re.Match[str]) -> str:
        removed.append(match[1])
        return " "

    def drop_hidden(match: re.Match[str]) -> str:
        attributes = match[2]
        if HIDING_STYLE.search(attributes) or _HIDDEN_ATTRIBUTE.search(attributes):
            removed.append(match[3])
            flags.add("hidden_text")
            return " "
        return match[0]

    visible = _COMMENT.sub(drop_comment, visible)
    visible = _ACTIVE.sub(" ", visible)
    visible = _ELEMENT.sub(drop_hidden, visible)
    if hidden.strip():
        flags.add("hidden_text")
    if any(has_instructions(part) for part in (visible, *removed)):
        flags.add("instructions")
    if has_personal_data(visible):
        flags.add("personal_data")
    secret = SECRET.search(text) is not None or SECRET.search(hidden) is not None
    return Inspected(visible, tuple(sorted(flags)), secret)


@lru_cache
def _recognizers() -> tuple[object, ...]:
    # Imported here: it takes seconds, and only the parser needs it.
    from presidio_analyzer import Pattern, PatternRecognizer
    from presidio_analyzer.predefined_recognizers import (
        CreditCardRecognizer,
        IbanRecognizer,
        PhoneRecognizer,
        UsSsnRecognizer,
    )

    # Presidio's own email recognizer downloads a list of domains. This one stays offline.
    email = PatternRecognizer(
        "EMAIL_ADDRESS", patterns=[Pattern("email", r"\b[\w.+-]{1,64}@[\w-]+(?:\.[\w-]+)+\b", 0.6)]
    )
    return (
        email,
        CreditCardRecognizer(),
        IbanRecognizer(),
        PhoneRecognizer(),
        UsSsnRecognizer(),
    )


def has_personal_data(text: str) -> bool:
    """Patterns only: addresses, phone, card, account and social security numbers.

    shortcut: does not look for names, add Presidio's language model if that is ever needed.
    """
    for recognizer in _recognizers():
        entities = recognizer.supported_entities  # type: ignore[attr-defined]
        found = recognizer.analyze(text, entities, None)  # type: ignore[attr-defined]
        if any(result.score >= 0.4 for result in found):
            return True
    return False
