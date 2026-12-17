"""MIME structure, parsed strictly by RFC 2045 and RFC 2046.

We only accept the MIME syntax that every parser, the spam filter
included, interprets the same way: a part's ``Content-Type`` and transfer
encoding, how a multipart splits into parts, and each part's header
section. Anything else is shown in a safe, reduced form: a part with a
malformed header section or ``Content-Type`` becomes an attachment of
unknown type, and a body that decoders would decode differently is not
shown. A line that a lenient parser might take for a delimiter when we
do not (see ``Lines``) marks the message as ambiguous, so it can be
refused.
"""

import binascii
import bisect
import itertools
import re
from typing import NamedTuple

from .header_section import stored_field

# RFC 2045 §5.1 ``token``; RFC 5322 §3.2.4 ``quoted-string``, in UTF-8 (RFC
# 6532), without a tab.
TOKEN = rb"[!#$%&'*+\-.^_`{|}~0-9A-Za-z]+"
QUOTED = rb'"(?:[^"\\\x00-\x1f\x7f]|\\[\x20-\x7e])*"'
QUOTED_PAIR = re.compile(rb"\\(.)")


def _params(space: bytes) -> tuple[re.Pattern[bytes], bytes]:
    """A pattern for one ``; name=value`` parameter, and one for the list
    of them after a type, allowing ``space`` around each item."""
    value = TOKEN + rb"|" + QUOTED
    one = rb";%s(%s)%s=%s(%s)%s" % (space, TOKEN, space, space, value, space)
    many = rb"(?P<params>(?:;%s%s%s=%s(?:%s)%s)*)(?:;%s)?" % (
        space,
        TOKEN,
        space,
        space,
        value,
        space,
        space,
    )
    return re.compile(one), many


# Spaces only: rspamd parses a Content-Disposition holding a tab
# differently.
PARAM, PARAMS = _params(rb" *")
# Spaces or tabs, which every parser treats alike in a Content-Type. Outlook
# writes ``multipart/alternative;<tab>boundary=``.
_CT_PARAM, _CT_PARAMS = _params(rb"[ \t]*")
_CONTENT_TYPE = re.compile(
    rb"[ \t]*(?P<type>%s)[ \t]*/[ \t]*(?P<subtype>%s)[ \t]*%s"
    % (TOKEN, TOKEN, _CT_PARAMS)
)

# Accepted boundaries: printable ASCII without a quote, backslash or
# semicolon (some parsers end the value there), not ending in a space.
# Looser than RFC 2046 §5.1.1 ``bchars`` because real mailers use "@" and
# other characters in quoted boundaries, and longer than its 70-character
# limit because parsers accept long ones as they are.
_BOUNDARY = re.compile(r"[ !#-:<-\[\]-~]*[!#-:<-\[\]-~]")

# rspamd 4.3.3 looks at no more than this many lines starting with "--";
# past that it stops splitting.
MAX_DELIMITERS = 100_000

# The encodings that leave the data as it is.
IDENTITY_ENCODINGS = frozenset({"7bit", "8bit", "binary"})
_TRANSFER_ENCODINGS = IDENTITY_ENCODINGS | {"quoted-printable", "base64"}


class Param(NamedTuple):
    """A parameter: its name lowercased, its value unquoted."""

    name: str
    value: str
    quoted: bool


class MediaType(NamedTuple):
    """A ``Content-Type`` value: type and subtype lowercased, the
    parameters in order."""

    type: str
    subtype: str
    params: list[Param]


# The type given to a part with a malformed ``Content-Type`` or header
# section.
OPAQUE = MediaType("application", "octet-stream", [])


def media_type(value: str) -> MediaType | None:
    """Parse an unfolded ``Content-Type`` value; None if it is not valid
    RFC 2045 syntax in UTF-8. Non-ASCII bytes arrive as surrogates
    (``header_section.stored_field``)."""
    raw = value.encode("utf-8", "surrogateescape")
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    match = _CONTENT_TYPE.fullmatch(raw)
    if match is None:
        return None
    params = []
    for param in _CT_PARAM.finditer(match["params"]):
        name, written = param.groups()
        quoted = written.startswith(b'"')
        if quoted:
            written = QUOTED_PAIR.sub(rb"\1", written[1:-1])
        params.append(Param(name.decode().lower(), written.decode(), quoted))
    return MediaType(
        match["type"].decode().lower(), match["subtype"].decode().lower(), params
    )


def boundary(media: MediaType) -> str | None:
    """The ``boundary`` parameter if it matches ``_BOUNDARY``, appears once
    (or repeated with the same value) and there is no RFC 2231
    ``boundary*``; else None."""
    values = {param.value for param in media.params if param.name == "boundary"}
    if len(values) != 1 or any(p.name.startswith("boundary*") for p in media.params):
        return None
    value = values.pop()
    return value if _BOUNDARY.fullmatch(value) else None


def boundary_values(media: MediaType) -> list[str]:
    """The values of the ``boundary`` and ``boundary*`` parameters, in
    order. The pieces of a continued one are left out."""
    return [
        param.value for param in media.params if param.name in ("boundary", "boundary*")
    ]


def charset_param(media: MediaType) -> str | None:
    """The one ``charset`` parameter, empty without one; None when there
    are several or an RFC 2231 one."""
    values = [param.value for param in media.params if param.name == "charset"]
    if len(values) > 1 or any(p.name.startswith("charset*") for p in media.params):
        return None
    return values[0] if values else ""


# ---------------------------------------------------------------------------
# Delimiter lines
# ---------------------------------------------------------------------------

_DASHES = re.compile(rb"[\r\n]--")
_LINE_END = re.compile(rb"[\r\n]")


class Lines:
    """The lines of a body a lenient reader may take as delimiters: those
    starting with "--" at the start of the body or after CR or LF, with
    their text compared without case and without trailing white space.
    Found once for the whole message."""

    def __init__(self, body: bytes):
        self.body = body
        # The text of each line, and where the dashes of the lines with it are.
        self.by_text: dict[bytes, list[int]] = {}
        self.overflow = False
        count = 0
        # Read as found: a list of every "--" line of a 10 MiB body of them
        # would take over 100 MB.
        dashes = itertools.chain(
            [0] if body.startswith(b"--") else [],
            (match.start() + 1 for match in _DASHES.finditer(body)),
        )
        for dash in dashes:
            line_end = _LINE_END.search(body, dash + 2)
            text = body[dash + 2 : line_end.start() if line_end else len(body)]
            text = text.rstrip(b" \t").lower()
            if not text:
                continue
            if count == MAX_DELIMITERS:
                self.overflow = True
                break
            count += 1
            self.by_text.setdefault(text, []).append(dash)

    def candidates(self, key: bytes, start: int, end: int) -> list[int]:
        """The lines of the delimiters of boundary ``key`` (lowercased) in
        ``body[start:end]``, closing ones included."""
        found = []
        for text in (key, key + b"--"):
            dashes = self.by_text.get(text, [])
            found += dashes[
                bisect.bisect_left(dashes, start) : bisect.bisect_left(dashes, end)
            ]
        return sorted(found)


class Split(NamedTuple):
    """The parts of a multipart body as ``(start, end)`` offsets, what is
    before the first delimiter and after the closing one, and whether a
    lenient reader could split it otherwise: at a line we did not take, in
    another case, after the closing delimiter, or past ``MAX_DELIMITERS``;
    or with a boundary ending in "--", whose delimiter lines it reads as
    closing ones."""

    parts: list[tuple[int, int]]
    preamble: tuple[int, int]
    epilogue: tuple[int, int]
    found: bool
    closed: bool
    ambiguous: bool


def split(lines: Lines, start: int, end: int, written: str) -> Split:
    """Split ``body[start:end]`` at the delimiter lines of boundary
    ``written``: a line that is "--", the boundary, "--" when closing, and
    white space, at the start of the body or after a line break. The line
    break before a delimiter is its own (RFC 2046 §5.1.1); without a closing
    delimiter, the last part runs to ``end``."""
    body = lines.body
    delimiter = b"--" + written.encode()
    candidates = lines.candidates(delimiter[2:].lower(), start, end)
    parts: list[tuple[int, int]] = []
    part_start: int | None = None
    preamble_end, epilogue = end, (end, end)
    closed = False
    taken = 0
    for dash in candidates:
        line = _AFTER_BOUNDARY.match(body, dash + len(delimiter))
        if (
            line is None
            or not body.startswith(delimiter, dash)
            or (dash > 0 and body[dash - 1] != 10)
        ):
            continue
        taken += 1
        if part_start is None:
            preamble_end = dash
        else:
            part_end = dash - 1
            if part_end > part_start and body[part_end - 1] == 13:
                part_end -= 1
            parts.append((part_start, max(part_start, part_end)))
        part_start = line.end()
        if line[1]:
            closed = True
            epilogue = (line.end(), end)
            break
    ambiguous = lines.overflow or taken < len(candidates) or delimiter.endswith(b"--")
    if part_start is None:
        return Split([], (start, end), (end, end), False, False, ambiguous)
    if not closed:
        parts.append((part_start, end))
    parts = [(first, last) for first, last in parts if last > first]
    return Split(parts, (start, preamble_end), epilogue, True, closed, ambiguous)


# What follows the boundary on a delimiter line: "--" when closing, white
# space, then a line break or the end of the body.
_AFTER_BOUNDARY = re.compile(rb"(--)?[ \t]*(?:\r\n|\n|\Z)")


# ---------------------------------------------------------------------------
# Header sections of parts
# ---------------------------------------------------------------------------

_EMPTY_LINE = re.compile(rb"\r?\n\r?\n")
_LONE_CR = re.compile(rb"\r(?!\n)")
# RFC 5322 §2.2 ``ftext`` and its colon, or a folded line.
_HEADER_LINE = re.compile(rb"[\x21-\x39\x3b-\x7e]+:.*|[ \t]+[^ \t].*")
_FIELD_START = re.compile(rb"[\x21-\x39\x3b-\x7e]+:")


class PartSection(NamedTuple):
    """A part's header fields (``stored_field``) and where its body starts.
    ``alike`` is False when some parser could read the header section
    differently (the fields are then empty). ``nul`` tells whether the
    header section, or text a parser might take for one, holds a NUL."""

    fields: list[tuple[str, str]]
    body_start: int
    alike: bool
    nul: bool = False


def part_section(body: bytes, start: int, end: int) -> PartSection:
    """The header section of the part ``body[start:end]``.

    A part that starts with a line break has no header section. Neither
    does one with no empty line whose first line is not a field. Otherwise
    every line up to the first empty one must be a field or a continuation,
    with no lone CR or NUL, for the section to be read.
    """
    if body.startswith(b"\r\n", start) or body.startswith(b"\n", start):
        return PartSection([], start + (2 if body[start] == 13 else 1), True)
    empty = _EMPTY_LINE.search(body, start, end)
    if empty is None:
        alike = not (
            _FIELD_START.match(body, start, end) or _LONE_CR.search(body, start, end)
        )
        return PartSection([], start, alike, not alike and b"\x00" in body[start:end])
    section = body[start : empty.start()]
    lines = re.split(rb"\r?\n", section)
    # Some readers end a name or value at a NUL.
    nul = b"\x00" in section
    alike = (
        not _LONE_CR.search(section)
        and not nul
        and bool(_FIELD_START.match(lines[0]))
        and all(_HEADER_LINE.fullmatch(line) for line in lines)
    )
    if not alike:
        return PartSection([], start, False, nul)
    fields: list[tuple[bytes, list[bytes]]] = []
    for line in lines:
        if line[:1] in (b" ", b"\t"):
            fields[-1][1].append(line)
        else:
            name, _, value = line.partition(b":")
            fields.append((name, [value]))
    return PartSection(
        [stored_field(name, b"\r\n".join(value)) for name, value in fields],
        empty.end(),
        True,
    )


# ---------------------------------------------------------------------------
# Transfer encodings
# ---------------------------------------------------------------------------


def transfer_encoding(values: list[str]) -> str | None:
    """The lowercased encoding named by the unfolded
    ``Content-Transfer-Encoding`` values, if they all give the same RFC 2045
    §6.1 name; else None, and the body is left undecoded."""
    names = {value.strip(" \t").lower() for value in values}
    if len(names) != 1:
        return None
    name = names.pop()
    return name if name in _TRANSFER_ENCODINGS else None


_BASE64_CHARS = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
_NOT_BASE64 = bytes(set(range(256)) - set(_BASE64_CHARS))
# A "=" that is not before two hex digits or a line break (RFC 2045 §6.7).
_BAD_QP = re.compile(rb"=(?![0-9A-Fa-f]{2}|\r?\n)")


def decode_base64(data: bytes) -> bytes | None:
    """A decoded base64 body, or None if decoders could disagree on it: a
    ``=`` other than the final padding, or an incomplete last group.
    Characters outside the base64 alphabet are ignored first."""
    chars = data.translate(None, _NOT_BASE64)
    # Groups of four, the last padded (RFC 2045 §6.8). Not a regex: a
    # repeated group keeps state per group, hundreds of MB for 5 MB.
    if (
        len(chars) % 4
        or chars.find(b"=", 0, max(len(chars) - 2, 0)) != -1
        or (chars[-2:-1] == b"=" and chars[-1:] != b"=")
    ):
        return None
    return binascii.a2b_base64(chars)


def looks_base64(data: bytes) -> bool:
    """Whether rspamd 4.3.3 decodes ``data`` with the base64 of the
    multipart it is in: base64 characters, white space only at either end
    of a line, and at least one character."""
    return bool(data.translate(None, b" \t\r\n")) and all(
        not line.strip(b" \t").translate(None, _BASE64_CHARS)
        for line in re.split(rb"[\r\n]", data)
    )


def decode_quoted_printable(data: bytes) -> bytes | None:
    """A decoded quoted-printable body, or None if it holds a ``=`` not
    followed by two hex digits or a line break: decoders disagree on
    those."""
    return None if _BAD_QP.search(data) else binascii.a2b_qp(data)
