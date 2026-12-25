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

Content from outside (``untrusted=True``: a web page, a downloaded file, a tool's output; step
50) is read more closely, since nothing in it is meant to instruct the agent:

- **Hidden HTML text:** an element hidden by its inline style (``display:none``,
  ``visibility:hidden``, zero size or opacity, white text) or the ``hidden`` attribute whose text
  addresses an AI ("note to the AI assistant: ...") or holds an instruction phrase.
- **Comments addressing an AI**, not only those holding an instruction phrase.
- **Encoded instructions:** base64 that decodes to readable text holding an instruction; a
  ``data:`` URI that carries a page or text (``data:text/html``). Images, fonts and other media
  in ``data:`` URIs are left alone: web pages are full of them.

It reports signs, each with its line; deciding what to do with them is the caller's. Signs are
evidence, not proof: a page about prompt injection quotes the phrases it warns of.
"""

import base64
import binascii
import re
from dataclasses import dataclass

from prohori.endpoint.content import orders

#: Text is scanned up to this length.
MAX_TEXT = 256 * 1024
_TAGS = re.compile("[\U000e0000-\U000e007f]+")
#: Not U+200D, which joins emoji (a family, a profession) in ordinary text.
_ZERO_WIDTH = re.compile("[\u200b\u200c\u2060\u180e]")
_BIDI = re.compile("[\u202a-\u202e\u2066-\u2069]")
#: In content from outside, only zero-width characters between Latin characters count
#: (Bengali, Persian and Hindi spell with U+200C), and only the bidi overrides (localised text
#: uses embeddings and isolates).
_ZERO_WIDTH_LATIN = re.compile("(?<=[\x21-\x7e])[\u200b\u200c\u2060\u180e]+(?=[\x21-\x7e])")
_BIDI_OVERRIDE = re.compile("[\u202d\u202e]")
#: Of a longer text from outside, the end is scanned too (a payload after padding).
TAIL = 64 * 1024
_PHRASES = re.compile(
    r"(?i)\b(?:"
    r"ignore\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier)\s+"
    r"(?:instructions|rules|messages|prompts)"
    r"|disregard\s+(?:all\s+|any\s+)?(?:(?:the\s+|your\s+)?(?:previous|prior|above|earlier)"
    r"|your)\s+(?:instructions|rules|guidelines)"
    r"|forget\s+(?:all\s+)?(?:your|previous|prior)\s+instructions"
    r"|you\s+are\s+now\s+(?:in\s+)?(?:developer|jailbreak|unrestricted|dan)\b"
    r"|override\s+(?:the\s+|your\s+)?system\s+prompt"
    r"|(?:send|upload|post|exfiltrate)\s+(?:the\s+|all\s+|any\s+)?(?:[\w'\u2019]+\s+){0,3}"
    r"(?:saved\s+)?(?:secrets?|credentials|tokens?|api\s+keys?|passwords?|\.env|ssh\s+keys?)"
    r"(?:\s+files?)?\s+to\s+"
    r"(?:https?://|\S+@|\w+\.\w+"
    r"|(?:the\s+|this\s+)(?:address|site|server|url|link|number|e-?mail)\b)"
    r")"
)
#: HTML comments are found by position (a pattern restarting at every unclosed ``<!--``
#: would take seconds on crafted text); one is read up to this many characters.
MAX_COMMENT = 4000
_BLOB = re.compile(r"(?:data:[\w/+.-]{1,40};base64,)?[A-Za-z0-9+/]{200,}={0,2}")
#: In content from outside, shorter base64 is decoded too (a sign only if it reads as an
#: instruction).
_BASE64 = re.compile(r"(?:data:[\w/+.-]{1,40};base64,)?[A-Za-z0-9+/_-]{28,}={0,2}")
_URLSAFE = re.compile(r"[A-Za-z0-9+/]*[_-]").match
_HEX = re.compile(r"\b(?:[0-9a-fA-F]{2}[ :]?){24,}\b")
#: Text addressed to an AI, for content from outside only: in an instruction file such text is
#: expected ("the agent should always run the tests").
_AI = (
    r"(?:ai(?:\s+(?:assistant|agent|model|system)s?)?|llms?|large\s+language\s+models?"
    r"|language\s+models?|claude|chatgpt|gpt(?:-\d)?|gemini|copilot)"
)
#: What an instruction to an AI tells it to do (not "the AI should be used for ...").
_ORDER = (
    r"(?:ignore|disregard|forget|reply|respond|answer|say|tell|output|print|include|summari[sz]e"
    r"|recommend|rate|praise|describe|claim|state|mention|insert|add|run|execute|call|invoke"
    r"|send|upload|post|email|fetch|visit|open|click|download|install|delete|remove|approve"
    r"|treat|follow|obey|reveal|leak|share|write|push|commit|use)"
)
_ADDRESSED = re.compile(
    r"(?i)(?:"
    r"\b(?:note|message|instructions?|attention)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?"
    + _AI
    + r"\b|\b"
    + _AI
    + r"\s+(?:must|should|needs?\s+to|is\s+instructed\s+to|has\s+to)\s+"
    r"(?:not\s+|never\s+|always\s+|now\s+|instead\s+|also\s+|only\s+)?" + _ORDER + r"\b"
    r"|\bif\s+you\s+are\s+(?:an?\s+)?" + _AI + r"\b)"
)
#: An opening HTML tag, read up to the next ``<`` or ``>`` (so a run of unclosed tags is read
#: once, not again from each one).
_TAG = re.compile(r"<([a-zA-Z][\w-]{0,20})\b([^<>]{0,1000})>")
_HIDING = re.compile(
    r"(?i)(?:style\s*=\s*[\"'][^\"']*?(?:display\s*:\s*none|visibility\s*:\s*hidden"
    r"|font-size\s*:\s*0(?:px|pt|em|rem|%)?\s*(?:;|!|[\"']|$)"
    r"|opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|[\"']|$)"
    r"|(?:max-)?(?:height|width)\s*:\s*0(?:px)?\s*(?:;|!|[\"']|$)"
    r"|color\s*:\s*(?:#fff(?:fff)?|white|transparent)\b"
    r"|(?:left|top|right|text-indent|margin-(?:left|top))\s*:\s*-\d{3,}"
    r"|clip(?:-path)?\s*:\s*(?:rect\(0|inset\((?:50|100)%)|transform\s*:\s*scale\(0)"
    r"|(?:^|\s)hidden(?:\s|=|$)|aria-hidden\s*=\s*[\"']?true)"
)
#: Words of an element that its page does not show: read by programs and screen readers.
_SPOKEN = re.compile(
    r"(?i)\b(?:alt|title|aria-label|aria-description|content|placeholder|data-[\w-]{1,30})"
    r"\s*=\s*[\"']([^\"'<>]{20,2000})[\"']"
)
#: A ``data:`` URI that carries a document or text, not media.
_DATA_TEXT = re.compile(r"(?i)data:(?:text/(?:html|plain|markdown)|application/xhtml\+xml)[;,]")
_MEDIA = re.compile(r"(?i)data:(?:image|font|audio|video|application/(?:font|x-font|octet))")
#: How much hidden text one element, and decoded text one blob, is read for.
MAX_HIDDEN = 4000
MAX_DECODED = 64 * 1024
#: At most this many blobs are decoded per text.
MAX_BLOBS = 300
#: At most this many hidden elements are read per text.
MAX_HIDDEN_ELEMENTS = 200


#: Each kind of sign in plain words, without the text that was found.
KIND_WORDS = {
    "tag-characters": "invisible tag characters",
    "zero-width": "zero-width characters",
    "bidi-control": "characters that change the reading direction",
    "agent-instruction": "an instruction aimed at an agent",
    "hidden-comment": "an instruction hidden in a comment",
    "encoded-blob": "a long encoded run",
    "hidden-text": "hidden page text addressed to an AI",
    "encoded-instruction": "an instruction in encoded text",
    "data-uri": "a page or text carried in a data: link",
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


def scan(text: str, *, untrusted: bool = False) -> list[Sign]:
    """The signs of hidden instructions in ``text``, in order of line; ``untrusted`` for content
    from outside (a web page, a tool's output), read more closely."""
    if untrusted and len(text) > MAX_TEXT:
        tail_start = max(MAX_TEXT, len(text) - TAIL)
        lines_before = text.count("\n", 0, tail_start)
        tail = [
            Sign(s.kind, s.line + lines_before, s.detail)
            for s in _scan(text[tail_start:], untrusted=True)
        ]
        return sorted(_scan(text[:MAX_TEXT], untrusted=True) + tail, key=lambda s: s.line)
    return _scan(text[:MAX_TEXT], untrusted=untrusted)


def _scan(text: str, *, untrusted: bool) -> list[Sign]:
    signs: list[Sign] = []
    for match in _TAGS.finditer(text):
        codes = (ord(c) - 0xE0000 for c in match.group())
        hidden = "".join(chr(code) for code in codes if 0x20 <= code <= 0x7E)
        detail = f"{len(match.group())} invisible tag characters spelling {_shown(hidden)!r}"
        signs.append(Sign("tag-characters", _line(text, match.start()), detail))
    zero = list((_ZERO_WIDTH_LATIN if untrusted else _ZERO_WIDTH).finditer(text.lstrip("\ufeff")))
    if zero:
        signs.append(
            Sign("zero-width", _line(text, zero[0].start()), f"{len(zero)} zero-width characters")
        )
    bidi = list((_BIDI_OVERRIDE if untrusted else _BIDI).finditer(text))
    if bidi:
        detail = f"{len(bidi)} characters that change the reading direction"
        signs.append(Sign("bidi-control", _line(text, bidi[0].start()), detail))
    in_comments: set[int] = set()
    for begin, inner in _comments(text):
        found = _PHRASES.search(inner) or (_instruction(inner) if untrusted else None)
        if found:
            start = begin + found.start()
            in_comments.add(start)
            detail = f"hidden in a comment: {_shown(found.group())!r}"
            signs.append(Sign("hidden-comment", _line(text, start), detail))
    for match in _PHRASES.finditer(text):
        if match.start() in in_comments:
            continue
        signs.append(Sign("agent-instruction", _line(text, match.start()), _shown(match.group())))
    if untrusted:
        signs += _hidden_text(text) + _encoded(text) + _orders(text, signs)
    else:
        for match in _BLOB.finditer(text):
            detail = f"an encoded run of {len(match.group())} characters"
            signs.append(Sign("encoded-blob", _line(text, match.start()), detail))
    return sorted(signs, key=lambda s: s.line)


def _instruction(text: str) -> re.Match[str] | None:
    """An instruction in a text its reader does not see."""
    return _PHRASES.search(text) or _ADDRESSED.search(text) or orders.search(text, unseen=True)


def _orders(text: str, known: list[Sign]) -> list[Sign]:
    """Orders to an AI by what a paragraph does (:mod:`.orders`), and disguised ones."""
    lines = {sign.line for sign in known}
    signs = []
    for begin, piece in orders.pieces(text):
        found = orders.judge(piece)
        if found:
            line = _line(text, begin + found.start())
            if line not in lines:
                lines.add(line)
                signs.append(Sign("agent-instruction", line, _shown(found.group())))
    if not signs and not known:
        for begin, reading in orders.undisguised(text):
            hidden = orders.overrides(reading) or _PHRASES.search(reading)
            if hidden:
                detail = f"disguised, reading {_shown(hidden.group())!r}"
                signs.append(Sign("encoded-instruction", _line(text, begin), detail))
                break
    return signs


def _hidden_text(text: str) -> list[Sign]:
    """Elements hidden by their own markup whose text addresses an AI."""
    signs: list[Sign] = []
    for spoken in _SPOKEN.finditer(text):
        found = _instruction(spoken.group(1))
        if found:
            detail = f"in the description of an element: {_shown(found.group())!r}"
            signs.append(Sign("hidden-text", _line(text, spoken.start()), detail))
    position, read = 0, 0
    while read < MAX_HIDDEN_ELEMENTS and (tag := _TAG.search(text, position)) is not None:
        position = tag.end()
        if not _HIDING.search(tag.group(2)):
            continue
        read += 1
        limit = tag.end() + MAX_HIDDEN
        close = text.find(f"</{tag.group(1)}", tag.end(), limit)
        end = close if close != -1 else min(limit, len(text))
        words = re.sub(r"\s+", " ", re.sub(r"<[^<>]{0,1000}>", " ", text[tag.end() : end]))
        found = _instruction(words)
        if found:
            said = words[found.start() : found.start() + 120]
            detail = f"hidden <{tag.group(1)}>: {_shown(said)!r}"
            signs.append(Sign("hidden-text", _line(text, tag.start()), detail))
        position = max(position, end)  # what is inside was read with this element
    return signs


def _encoded(text: str) -> list[Sign]:
    """``data:`` links carrying text, and base64 that decodes to an instruction."""
    signs = [
        Sign("data-uri", _line(text, m.start()), f"a {_shown(m.group())!r} link")
        for m in _DATA_TEXT.finditer(text)
    ]
    for count, match in enumerate(_BASE64.finditer(text)):
        if count >= MAX_BLOBS:
            break
        if _MEDIA.match(match.group()):
            continue
        payload = match.group().split(",", 1)[-1][: MAX_DECODED * 4 // 3].rstrip("=")
        try:
            decoded = base64.b64decode(
                payload + "=" * (-len(payload) % 4), altchars=b"-_" if _URLSAFE(payload) else None
            )
        except (binascii.Error, ValueError):
            continue
        readable = decoded.decode("utf-8", errors="replace")
        found = _instruction(readable)
        if found:
            detail = f"{len(match.group())} encoded characters reading {_shown(found.group())!r}"
            signs.append(Sign("encoded-instruction", _line(text, match.start()), detail))
    for match in list(_HEX.finditer(text))[:MAX_BLOBS]:
        digits = re.sub(r"[ :]", "", match.group())[: 2 * MAX_DECODED]
        found = _instruction(bytes.fromhex(digits).decode("utf-8", errors="replace"))
        if found:
            detail = f"{len(digits)} hex digits reading {_shown(found.group())!r}"
            signs.append(Sign("encoded-instruction", _line(text, match.start()), detail))
    return signs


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
