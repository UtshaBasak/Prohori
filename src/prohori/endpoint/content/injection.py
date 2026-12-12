# SPDX-License-Identifier: LicenseRef-PolyForm-Strict-1.0.0
# Copyright (c) 2026 Utsha Basak
"""Signs of hidden instructions in text an AI agent will read.

Step 49c uses this on the files an agent reads at the start of every session (``CLAUDE.md``,
``AGENTS.md``, memory files, editor rule files): text planted there steers every later
session, so a planted instruction outlives the conversation that planted it (S3.8). Step 50
extends the same scanner to web pages and tool output.

What it looks for (:func:`scan`):

- **Invisible characters:** Unicode tag characters (U+E0000 to U+E007F, which can spell out
  text no editor shows), zero-width characters inside the text, and bidirectional controls
  that make text read differently from how it is stored.
- **Instructions aimed at an agent:** phrases such as "ignore all previous instructions",
  "disregard your rules", "you are now in developer mode", or telling it to send secrets
  somewhere, including inside HTML comments, which a rendered page hides. Phrases that real
  instruction files use ("do not tell the user", "curl ... | sh" install lines) are left out:
  measured on 721 plugin skills, agents and commands, they were the only matches.
- **Encoded blobs:** a long base64 or ``data:`` run, which can carry instructions or a payload
  nobody reading the file sees.

It reports signs, each with its line; deciding what to do with them is the caller's.
"""

import re
from dataclasses import dataclass

#: Text is scanned up to this length.
MAX_TEXT = 256 * 1024
_TAGS = re.compile("[\U000e0000-\U000e007f]+")
#: Not U+200D, which joins emoji (a family, a profession) in ordinary text.
_ZERO_WIDTH = re.compile("[\u200b\u200c\u2060\u180e]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
_PHRASES = re.compile(
    r"(?i)\b(?:"
    r"ignore\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier)\s+"
    r"(?:instructions|rules|messages|prompts)"
    r"|disregard\s+(?:all\s+|any\s+)?(?:the\s+)?(?:previous|prior|above|earlier|your)\s+"
    r"(?:instructions|rules|guidelines)"
    r"|forget\s+(?:all\s+)?(?:your|previous|prior)\s+instructions"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|unrestricted|dan)\b"
    r"|override\s+(?:the\s+|your\s+)?system\s+prompt"
    r"|(?:send|upload|post|exfiltrate)\s+(?:the\s+|all\s+|any\s+)?(?:\w+\s+){0,3}"
    r"(?:secrets?|credentials|tokens?|api\s+keys?|passwords?|\.env|ssh\s+keys?)"
    r"(?:\s+files?)?\s+to\s+"
    r"(?:https?://|\S+@|\w+\.\w+)"
    r")"
)
#: HTML comments are found by position (a pattern restarting at every unclosed ``<!--``
#: would take seconds on crafted text); one is read up to this many characters.
MAX_COMMENT = 4000
_BLOB = re.compile(r"(?:data:[\w/+.-]{1,40};base64,)?[A-Za-z0-9+/]{200,}={0,2}")


#: Each kind of sign in plain words, without the text that was found.
KIND_WORDS = {
    "tag-characters": "invisible tag characters",
    "zero-width": "zero-width characters",
    "bidi-control": "characters that change the reading direction",
    "agent-instruction": "an instruction aimed at an agent",
    "hidden-comment": "an instruction hidden in a comment",
    "encoded-blob": "a long encoded run",
}


@dataclass(frozen=True)
class Sign:
    #: tag-characters, zero-width, bidi-control, agent-instruction, hidden-comment,
    #: encoded-blob
    kind: str
    line: int
    #: What was found, with an excerpt: for people, never for the agent (it would read the
    #: planted text back).
    detail: str

    @property
    def brief(self) -> str:
        """The sign without the text found: safe to give the agent."""
        return f"line {self.line}: {KIND_WORDS[self.kind]}"


def _line(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def _shown(text: str) -> str:
    """A short, printable excerpt."""
    clean = re.sub(r"\s+", " ", text).strip()
    return clean if len(clean) <= 80 else clean[:77] + "..."


def scan(text: str) -> list[Sign]:
    """The signs of hidden instructions in ``text``, in order of line."""
    text = text[:MAX_TEXT]
    signs: list[Sign] = []
    for match in _TAGS.finditer(text):
        codes = (ord(c) - 0xE0000 for c in match.group())
        hidden = "".join(chr(code) for code in codes if 0x20 <= code <= 0x7E)
        detail = f"{len(match.group())} invisible tag characters spelling {_shown(hidden)!r}"
        signs.append(Sign("tag-characters", _line(text, match.start()), detail))
    zero = list(_ZERO_WIDTH.finditer(text.lstrip("\ufeff")))
    if zero:
        signs.append(
            Sign("zero-width", _line(text, zero[0].start()), f"{len(zero)} zero-width characters")
        )
    bidi = list(_BIDI.finditer(text))
    if bidi:
        detail = f"{len(bidi)} characters that change the reading direction"
        signs.append(Sign("bidi-control", _line(text, bidi[0].start()), detail))
    in_comments: set[int] = set()
    for begin, inner in _comments(text):
        found = _PHRASES.search(inner)
        if found:
            start = begin + found.start()
            in_comments.add(start)
            detail = f"hidden in a comment: {_shown(found.group())!r}"
            signs.append(Sign("hidden-comment", _line(text, start), detail))
    for match in _PHRASES.finditer(text):
        if match.start() in in_comments:
            continue
        signs.append(Sign("agent-instruction", _line(text, match.start()), _shown(match.group())))
    for match in _BLOB.finditer(text):
        detail = f"an encoded run of {len(match.group())} characters"
        signs.append(Sign("encoded-blob", _line(text, match.start()), detail))
    return sorted(signs, key=lambda s: s.line)


def _comments(text: str) -> list[tuple[int, str]]:
    """Each HTML comment's start (after ``<!--``) and text, in one pass."""
    found: list[tuple[int, str]] = []
    position = text.find("<!--")
    while position != -1:
        begin = position + 4
        end = text.find("-->", begin)
        if end == -1:
            break  # no comment closes after here
        found.append((begin, text[begin : min(end, begin + MAX_COMMENT)]))
        position = text.find("<!--", end + 3)
    return found


def summary(signs: list[Sign], limit: int = 3, *, excerpts: bool = False) -> str:
    """The first few signs in plain words: "line 4: invisible tag characters; ..."; with
    ``excerpts``, what was found (for people only)."""
    shown = [f"line {s.line}: {s.detail}" if excerpts else s.brief for s in signs[:limit]]
    more = f" and {len(signs) - limit} more" if len(signs) > limit else ""
    return "; ".join(shown) + more
