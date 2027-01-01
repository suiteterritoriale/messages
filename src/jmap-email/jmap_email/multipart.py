"""MIME structure, parsed strictly by RFC 2045 and RFC 2046.

We only accept the MIME syntax that every parser interprets the same way
("Third-party parsers" in the README): a part's ``Content-Type`` and transfer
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
# Spaces or tabs, which every parser treats alike in a Content-Type, unless
# they come from a fold (``parser._media_type``). Outlook writes
# ``multipart/alternative;<tab>boundary=``.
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

# rspamd 4.3.4 looks at no more than this many lines starting with "--";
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
        # Where the dashes of all of them are, in order, and their text.
        self.dashes: list[int] = []
        self.texts: list[bytes] = []
        # One object for a text: a line repeated does not take memory again.
        same: dict[bytes, bytes] = {}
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
            text = same.setdefault(text, text)
            self.by_text.setdefault(text, []).append(dash)
            self.dashes.append(dash)
            self.texts.append(text)

    def count(self, start: int, end: int) -> int:
        """How many of these lines are in ``body[start:end]``."""
        return bisect.bisect_left(self.dashes, end) - bisect.bisect_left(
            self.dashes, start
        )

    def prefixed(self, key: bytes, start: int, end: int) -> bool:
        """Whether a line in ``body[start:end]`` begins with "--" and
        boundary ``key`` (lowercased) and is no delimiter line of it: one
        RFC 2046 §5.1.1 takes for a delimiter, as it compares only the
        beginning of a line (``--boundaryX``, a nested boundary that begins
        with this one)."""
        exact = {key, key + b"--"}
        first = bisect.bisect_left(self.dashes, start)
        for text in self.texts[first : bisect.bisect_left(self.dashes, end)]:
            if text.startswith(key) and text not in exact:
                return True
        return False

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
    another case, after the closing delimiter, at a line that only begins
    with the boundary, inside a line, or past ``MAX_DELIMITERS``."""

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
    # Where no delimiter line ends a part, or only a closing one starts them,
    # mail-parser takes the first delimiter inside a line.
    if part_start is not None and closed and not parts:
        inside = body.find(delimiter, start, preamble_end)
    elif part_start is not None and not closed:
        inside = body.find(delimiter, part_start, end)
    else:
        inside = -1
    ambiguous = (
        lines.overflow
        or taken < len(candidates)
        or lines.prefixed(delimiter[2:].lower(), start, end)
        or inside != -1
    )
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
# A line that is no continuation, so may start a field.
_UNFOLDED_LINE = re.compile(rb"(?:^|\n)[^ \t]")
# A ``Content-Type`` and the lines continuing it, wherever it is.
_CONTENT_TYPE_LINES = re.compile(
    rb"content-type[^\r\n]*+(?:(?:\r*\n|\r)[ \t\f\v][^\r\n]*+)*+"
)
# A ``boundary`` parameter: the mark of its RFC 2231 form, or its value,
# quoted (the quote may be left open) or not, or the comment before it.
_BOUNDARY_VALUE = re.compile(
    rb'boundary(?:(\*)|\s*=\s*(?:"([^"\r\n]*)|(\(|[^";(\s]+)))'
)


class PartSection(NamedTuple):
    """A part's header fields (``stored_field``) and where its body starts.
    ``alike`` is False when some parser could read the header section
    differently (the fields are then empty). ``nul`` tells whether the
    header section, or text a parser might take for one, holds a NUL."""

    fields: list[tuple[str, str]]
    body_start: int
    alike: bool
    nul: bool = False


def part_section(
    body: bytes, start: int, end: int, max_fields: int | None = None
) -> PartSection:
    """The header section of the part ``body[start:end]``.

    A part that starts with a line break has no header section. One with
    no empty line does not read unless empty: it is all header to
    mail-parser, a body to rspamd when its first line is not a field.
    Otherwise every line up to the first empty one must be a field or a
    continuation, with no lone CR or NUL, and there must be at most
    ``max_fields`` fields, for the section to be read.
    """
    if body.startswith(b"\r\n", start) or body.startswith(b"\n", start):
        return PartSection([], start + (2 if body[start] == 13 else 1), True)
    empty = _EMPTY_LINE.search(body, start, end)
    if empty is None:
        # Readers that do not take it all for header may still find fields
        # in it: from its first line, or past a lone CR.
        header = bool(
            _FIELD_START.match(body, start, end) or _LONE_CR.search(body, start, end)
        )
        return PartSection(
            [], start, start == end, header and b"\x00" in body[start:end]
        )
    section = body[start : empty.start()]
    # Some readers end a name or value at a NUL.
    nul = b"\x00" in section
    if (
        max_fields is not None
        and section.count(b"\n") >= max_fields
        and next(
            itertools.islice(_UNFOLDED_LINE.finditer(section), max_fields, None),
            None,
        )
    ):
        return PartSection([], start, False, nul)
    lines = re.split(rb"\r?\n", section)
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


def first_lines(body: bytes, start: int, end: int) -> bytes:
    """The lines of the part ``body[start:end]`` up to its first empty one,
    which a lenient reader takes for its header section."""
    empty = _EMPTY_LINE.search(body, start, end)
    return body[start : empty.start() if empty else end]


def names_composite(body: bytes, start: int, end: int) -> bool:
    """Whether ``first_lines`` name a multipart or a message."""
    section = first_lines(body, start, end).lower()
    return b"multipart" in section or b"message" in section


def names_boundary_of(
    body: bytes, start: int, end: int, boundaries: tuple[bytes, ...]
) -> bool:
    """Whether the part ``body[start:end]`` holds a boundary that is,
    begins or begins with one of ``boundaries`` (lowercased): its own, or
    one of a multipart in it. Or whether it may: a boundary is in RFC 2231
    form, holds an encoded word, or follows a comment. Only after a
    ``Content-Type``: a text may say ``boundary = (0, 1)``."""
    part = body[start:end].lower().replace(b"\x00", b"")
    values = set()
    for field in _CONTENT_TYPE_LINES.findall(part):
        for extended, quoted, token in _BOUNDARY_VALUE.findall(field):
            value = quoted or token
            if extended or value == b"(" or b"=?" in value:
                return True
            values.add(value.replace(b"\\", b""))
    return any(
        value.startswith(other) or other.startswith(value)
        for value in values - {b""}
        for other in boundaries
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
# Or a CR not before a LF: mail-parser drops it, rspamd and Python keep it.
_BAD_QP = re.compile(rb"=(?![0-9A-Fa-f]{2}|\r?\n)|\r(?!\n)")


def decode_base64(data: bytes, partial: bool = False) -> bytes | None:
    """A decoded base64 body, up to its first ``=`` (RFC 2045 §6.8: the
    end of the data), what is not of the alphabet skipped. Every decoder
    reads that much alike; past it, some stop (Perl's MIME::Base64,
    rspamd with ``rspamd-base64-padding.patch``), others go on (a stock
    rspamd, mail-parser), each its own way. None when the data before it
    ends in a group of one character, or of two or three with no ``=``
    after: decoders read the bits left otherwise. With ``partial``, the
    bytes before that group instead."""
    chars = data.translate(None, _NOT_BASE64)
    end = chars.find(b"=")
    if end != -1:
        chars = chars[:end]
    rest = len(chars) % 4
    if rest == 1 or (rest and end == -1):
        if not partial:
            return None
        chars, rest = chars[: len(chars) - rest], 0
    return binascii.a2b_base64(chars + b"=" * (-rest % 4))


def base64_after_padding(data: bytes) -> bool:
    """Whether base64 ``data`` has data after its first ``=``: lists append
    their footer so, encoded apart. It is not decoded (``decode_base64``)."""
    return b"=" in data.translate(None, _NOT_BASE64).rstrip(b"=")


def looks_base64(data: bytes) -> bool:
    """Whether rspamd 4.3.4 decodes ``data`` with the base64 of the
    multipart it is in: base64 characters, white space only at either end
    of a line, and at least one character."""
    return (
        _NOT_BASE64_OR_SPACE.search(data) is None
        and _SPACE_IN_LINE.search(data) is None
        and bool(data.strip(b" \t\r\n"))
    )


_NOT_BASE64_OR_SPACE = re.compile(rb"[^A-Za-z0-9+/= \t\r\n]")
_SPACE_IN_LINE = re.compile(rb"[A-Za-z0-9+/=][ \t]+[A-Za-z0-9+/=]")


def decode_quoted_printable(data: bytes) -> bytes | None:
    """A decoded quoted-printable body, or None if it holds a ``=`` not
    followed by two hex digits or a line break, or a lone CR: decoders
    disagree on those."""
    return None if _BAD_QP.search(data) else binascii.a2b_qp(data)
