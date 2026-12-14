"""Where a multipart body splits into parts, read as rspamd reads it.

The spam filter scans the parts it finds; the reader is shown the parts we
find. Python's ``email`` package splits a body otherwise than rspamd 4.3.3
(``src/libmime/mime_parser.c``) on broken input, so this module takes over
only what decides the split:

- the media type and ``boundary`` of a ``Content-Type`` value
  (``rspamd_content_type_parser``, then ``rspamd_mime_header_sanity_check``
  on the boundary), and which of several ``Content-Type``
  fields counts: the first that reads, unless a later one is multipart;
- the delimiter lines: a line starting with ``--``, after CR, LF or at the
  start of the body, compared to the boundary without case and without
  trailing white space. With no boundary, the first such line is taken as
  one;
- where the header section of a part ends (``rspamd_string_find_eoh``) and
  which of its lines are fields (``rspamd_mime_headers_process``): a line
  that is not one is skipped, and the next ones are still read;
- which transfer encoding a part has, and how base64, quoted-printable
  and uuencode decode (``rspamd_mime_part_get_cte``, ``base64_decode_ref``,
  ``rspamd_decode_qp_buf``, ``rspamd_decode_uue_buf``), the stdlib
  decoding what it decodes alike.

Header values, parameters other than ``boundary`` and charsets stay with
the stdlib. rspamd's leftovers
pass, which also scans delimiter lines outside the declared structure, is
not followed: it gives parts that rspamd scans and that are not shown.
"""

import binascii
import bisect
import itertools
import re
from typing import NamedTuple

# g_ascii_isspace, which unlike C's isspace leaves out VT.
_SPACE = frozenset(b" \t\n\f\r")
_SPACE_CHARS = frozenset(" \t\n\f\r")
_WSP = frozenset(b" \t")

# rspamd counts at most this many delimiter candidates in a message.
MAX_DELIMITERS = 100_000


# ---------------------------------------------------------------------------
# Content-Type values
# ---------------------------------------------------------------------------


class Param(NamedTuple):
    """A parameter as written: its name lowercased, its value with the
    quoted pairs of a quoted one undone."""

    name: str
    value: str
    quoted: bool


class MediaType(NamedTuple):
    """A ``Content-Type`` value as rspamd reads it: type and subtype
    lowercased, the parameters in order."""

    type: str
    subtype: str
    params: list[Param]


def _unquote_pairs(text: str) -> str:
    """Drop each backslash and keep what follows; a final one stays."""
    return re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL)


def media_type(value: str) -> MediaType | None:
    """Read a ``Content-Type`` value, or return None when it has no type.

    A port of ``rspamd_content_type_parser`` (rspamd 4.3.3). White space and
    comments may stand between the type and ``/``, so ``multipart (c)
    /mixed`` is ``multipart/mixed``, and around the ``=`` of a parameter.
    A comment does not end at an escaped ``\\)``. A value ends at white
    space, ``(`` or ``;``; a ``"`` starts a quoted one, which ends at the
    next unescaped ``"`` (``boundary="zz""`` is ``zz``) and is no value when
    it does not end. A name without a value ends at ``;``.
    """
    (
        in_type,
        after_type,
        in_subtype,
        after_subtype,
        in_name,
        after_name,
        in_value,
        after_quote,
        in_space,
        in_quoted,
        in_comment,
    ) = range(11)
    state, next_state = in_space, in_type
    main = sub = ""
    params: list[Param] = []
    name: str | None = None
    equals = False
    depth = 0
    start = pos = 0
    quoted_value = ""
    end = len(value)

    def add(param_value: str, quoted: bool) -> None:
        if name:
            params.append(Param(_ascii_lower(name), param_value, quoted))

    while pos < end:
        char = value[pos]
        if state == in_type:
            if char == ";":
                main = value[start:pos]
                state = after_subtype
            elif char == "/":
                main = value[start:pos]
                state, next_state = in_space, in_subtype
                pos += 1
            elif char in _SPACE_CHARS or char == "(":
                main = value[start:pos]
                state = after_type
            else:
                pos += 1
        elif state == after_type:
            if char in _SPACE_CHARS:
                pos += 1
            elif char == "(":
                state, next_state, depth = in_comment, after_type, 1
                pos += 1
            elif char == "/":
                state, next_state = in_space, in_subtype
                pos += 1
            else:
                # A type without a subtype.
                state = after_subtype
        elif state == in_subtype:
            if char in _SPACE_CHARS or char in ";(":
                sub = value[start:pos]
                state = after_subtype
            else:
                pos += 1
        elif state == after_subtype:
            # Between parameters: each starts here, from a clean state.
            if char == ";" or char in _SPACE_CHARS:
                pos += 1
            elif char == "(":
                state, next_state, depth = in_comment, after_subtype, 1
                pos += 1
            else:
                start, state, name, equals = pos, in_name, None, False
        elif state == in_name:
            if char == "=":
                name, state, equals = value[start:pos], after_name, True
                pos += 1
            elif char in _SPACE_CHARS:
                name, state = value[start:pos], after_name
            elif char == "(":
                name = value[start:pos]
                state, next_state, depth = in_comment, after_name, 1
                pos += 1
            elif char == ";":
                state = after_subtype
            else:
                pos += 1
        elif state == after_name:
            if char in _SPACE_CHARS:
                pos += 1
            elif char == "=" and not equals:
                equals = True
                pos += 1
            elif char == "(":
                state, next_state, depth = in_comment, after_name, 1
                pos += 1
            elif equals:
                # Even a second "=", which starts the value, and is the only
                # "=" that resets the flag.
                start, state = pos, in_value
                if char == "=":
                    equals = False
            else:
                # A name without a value: the next one starts here, or
                # after the ";" here.
                start, state, name = pos, in_name, None
        elif state == in_value:
            if char == '"':
                pos += 1
                start, state, next_state = pos, in_quoted, after_quote
            elif char in _SPACE_CHARS or char in "(;":
                add(value[start:pos], False)
                state = after_subtype
                if char == "(":
                    state, next_state, depth = in_comment, after_subtype, 1
                if char not in _SPACE_CHARS:
                    pos += 1
            else:
                pos += 1
        elif state == after_quote:
            add(quoted_value, True)
            # At the closing quote.
            pos += 1
            if pos == end:
                break
            char = value[pos]
            if char == ";":
                pos += 1
                state = after_subtype
            elif char in _SPACE_CHARS:
                state = after_subtype
            elif char == "(":
                state, next_state, depth = in_comment, after_subtype, 1
                pos += 1
            else:
                start, state, name, equals = pos, in_name, None, False
        elif state == in_quoted:
            if char == "\\":
                pos = min(pos + 2, end)
            elif char == '"':
                quoted_value = _unquote_pairs(value[start:pos])
                state = next_state
            else:
                pos += 1
        elif state == in_comment:
            if char == "\\":
                pos = min(pos + 2, end)
                continue
            pos += 1
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0 and pos < end:
                    if value[pos] in _SPACE_CHARS:
                        state = in_space
                    else:
                        start, state = pos, next_state
        elif char in _SPACE_CHARS:
            pos += 1
        elif char == "(":
            state, depth = in_comment, 1
            pos += 1
        else:
            start, state = pos, next_state
    if state == in_type:
        main = value[start:pos]
    elif state == in_subtype:
        sub = value[start:pos]
    elif state == in_value:
        add(value[start:pos], False)
    if not main:
        return None
    main, sub = _ascii_lower(main), _ascii_lower(sub)
    if sub == "alternate":
        sub = "alternative"
    return MediaType(main, sub, params)


def _ascii_lower(text: str) -> str:
    """Lowercase A-Z only, as rspamd does."""
    return text.translate(_ASCII_LOWER)


_ASCII_LOWER = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz")


def _percent_decode(text: str) -> str:
    """Undo ``%XX`` escapes of RFC 2231 data; a ``%`` without two hex
    digits stays. A byte above 0x7F is kept as the stdlib keeps raw bytes
    (surrogate escaped), so it encodes back to itself."""

    def byte(match: re.Match[str]) -> str:
        code = int(match.group(1), 16)
        return chr(code) if code < 0x80 else chr(0xDC00 + code)

    return re.sub(r"%([0-9A-Fa-f]{2})", byte, text)


def _rfc2231_data(value: str) -> str:
    """The data of ``charset'language'data``, ``charset'data`` or ``data``."""
    first = value.find("'")
    if first < 0:
        return value
    second = value.find("'", first + 1)
    return value[(second if second >= 0 else first) + 1 :]


# ``name*``, ``name*N`` and ``name*N*`` (RFC 2231), N without a leading zero
# and below 1000, as rspamd takes them.
_RFC2231_NAME_RE = re.compile(r"(.*?)\*(?:(0|[1-9][0-9]{0,2})(\*?))?")


def boundary(media: MediaType) -> str:
    """The ``boundary`` parameter as rspamd takes it, before RFC 2047
    decoding: the first value, when it is a plain one. When the first one
    is an RFC 2231 one: the first ``boundary*=`` that has data with good
    escapes, else the pieces ``boundary*0``, ``boundary*1``... up to a
    missing or repeated one, else the first plain value. The charset an
    RFC 2231 value names is not applied. Empty without a value."""
    plain: str | None = None
    extended: str | None = None
    pieces: dict[int, str] = {}
    first_is_plain: bool | None = None
    accept_pieces = True
    for param in media.params:
        match = _RFC2231_NAME_RE.fullmatch(param.name)
        if param.name == "boundary":
            if first_is_plain is None:
                first_is_plain = True
            if plain is None:
                plain = param.value
            continue
        if not match or match.group(1) != "boundary":
            continue
        if first_is_plain is None:
            first_is_plain = False
        if match.group(2) is None:
            data = _rfc2231_data(param.value)
            if (
                extended is None
                and data
                and not re.search(r"%(?![0-9A-Fa-f]{2})", data)
            ):
                extended = _percent_decode(data)
            continue
        number, starred = int(match.group(2)), bool(match.group(3))
        if not accept_pieces or number in pieces or (starred and param.quoted):
            accept_pieces = False
            continue
        data = _rfc2231_data(param.value) if number == 0 and starred else param.value
        pieces[number] = _percent_decode(data) if starred else data
    if first_is_plain:
        return plain or ""
    if extended is not None:
        return extended
    joined: list[str] = []
    while len(joined) in pieces:
        joined.append(pieces[len(joined)])
    if joined:
        return "".join(joined)
    return plain or ""


def boundary_values(media: MediaType) -> list[str]:
    """The values of the ``boundary`` and ``boundary*`` parameters, as
    written, in order. The pieces of a continued one are left out."""
    return [
        param.value
        for param in media.params
        if param.name == "boundary"
        or (
            (match := _RFC2231_NAME_RE.fullmatch(param.name)) is not None
            and match.group(1) == "boundary"
            and not match.group(2)
        )
    ]


def is_boundary_piece(name: str) -> bool:
    """Whether a parameter is a piece of an RFC 2231 continued ``boundary``:
    ``boundary*0``, ``boundary*1*``..."""
    match = _RFC2231_NAME_RE.fullmatch(name)
    return bool(match and match.group(1) == "boundary" and match.group(2))


def sanity_checked(value: str) -> str:
    """A parameter value as ``rspamd_mime_header_decode`` leaves it once
    decoded (``rspamd_mime_header_sanity_check``): each ASCII white space
    is a space, each other ASCII control character a ``?``, and each byte
    that is not UTF-8 (a surrogate escape here) U+FFFD."""
    return value.translate(_SANITY_CHECK)


_SANITY_CHECK = {
    **dict.fromkeys([*range(0x20), 0x7F], "?"),
    **{ord(c): " " for c in _SPACE_CHARS},
    **dict.fromkeys(range(0xDC80, 0xDD00), "\ufffd"),
}


def delimiter_key(value: str) -> bytes:
    """The boundary as delimiter lines are compared to it: lowercased (ASCII)
    and without trailing white space, but for its first character."""
    key = value.encode("utf-8", "surrogateescape").lower()
    stripped = key.rstrip(b" \t")
    return stripped or key[:1]


# ---------------------------------------------------------------------------
# Delimiter lines
# ---------------------------------------------------------------------------


class Delimiter(NamedTuple):
    """A line starting with ``--``: where its dashes are, where the data
    after it starts, the text after the dashes lowercased (without a final
    ``--`` when ``closing``), and that text whole."""

    dash: int
    start: int
    key: bytes
    closing: bool
    full: bytes


_DELIMITER_RE = re.compile(rb"[\r\n]--")


def _delimiter_at(body: bytes, dash: int) -> Delimiter | None:
    """The delimiter whose ``--`` is at ``dash``, or None for a bare ``--``."""
    text_start = dash + 2
    end = text_start
    while end < len(body) and body[end] not in b"\r\n":
        end += 1
    text = body[text_start:end].rstrip(b" \t").lower()
    if not text:
        return None
    if len(text) > 2 and text.endswith(b"--"):
        # rspamd starts the data after a closing line at its final dashes.
        return Delimiter(dash, text_start + len(text) - 2, text[:-2], True, text)
    # Only spaces and tabs are left on the line, then its line break.
    start = text_start + len(text)
    while start < len(body) and body[start] in _WSP:
        start += 1
    if body.startswith(b"\r\n", start):
        start += 2
    elif start < len(body):
        start += 1
    return Delimiter(dash, start, text, False, text)


class Delimiters:
    """Every delimiter line of a body, looked up by the boundary it matches.

    Found once for the whole message, as rspamd does, so a deep tree does
    not scan its body once per level.
    """

    def __init__(self, body: bytes, limit: int = MAX_DELIMITERS):
        self.body = body
        self.lines: list[Delimiter] = []
        self.starts: list[int] = []
        self.by_key: dict[bytes, list[int]] = {}
        # Read as they are found: a list of every ``--`` line start would
        # take over 100 MB for a 10 MiB body of them.
        dashes = itertools.chain(
            [0] if body.startswith(b"--") else [],
            (match.start() + 1 for match in _DELIMITER_RE.finditer(body)),
        )
        for dash in dashes:
            if len(self.lines) >= limit:
                break
            line = _delimiter_at(body, dash)
            if line is None:
                continue
            index = len(self.lines)
            self.lines.append(line)
            self.starts.append(line.start)
            self.by_key.setdefault(line.key, []).append(index)
            if line.closing:
                self.by_key.setdefault(line.full, []).append(index)


class Split(NamedTuple):
    """The parts of a multipart body as ``(start, end)`` offsets, empty ones
    left out, with what is before the first delimiter and after the closing
    one, and the key the delimiters were matched with.

    ``inexact``: a delimiter line taken does not hold the boundary as
    written (RFC 2046 §5.1.1), but matches it without case or without the
    boundary's trailing white space. ``reopened``: a closing delimiter did
    not close. ``at_dashes``: the parts that start at the final ``--`` of
    their delimiter line, as rspamd starts them after a line ending in
    ``--`` that does not close (a boundary ending in ``--``, ``reopened``)."""

    parts: list[tuple[int, int]]
    preamble: tuple[int, int]
    epilogue: tuple[int, int]
    found: bool
    closed: bool
    key: bytes | None
    inexact: bool = False
    reopened: bool = False
    at_dashes: frozenset[int] = frozenset()


def split(
    delimiters: Delimiters,
    start: int,
    end: int,
    key: bytes | None,
    boundary: bytes | None = None,
) -> Split:
    """Split ``body[start:end]`` at the delimiters of ``key``, or of the
    first delimiter line when ``key`` is None (rspamd's guess).

    The first delimiter opens the first part, each next one ends a part
    and opens another, and the closing one ends the last; without it, the
    last part runs to ``end``. A closing delimiter does not close when the
    next delimiter line of the body is of the same boundary: the part after
    it starts at its final ``--``.

    ``boundary``, the value ``key`` comes from, is what the delimiter lines
    taken are compared to for ``inexact``.
    """
    lines = delimiters.lines
    body = delimiters.body
    if key is None:
        first = bisect.bisect_left(delimiters.starts, start)
        if first == len(lines) or lines[first].dash > end:
            return Split([], (start, end), (end, end), False, False, None)
        key = lines[first].key
    candidates = delimiters.by_key.get(key, [])
    position = bisect.bisect_left(candidates, start, key=lambda i: lines[i].start)
    parts: list[tuple[int, int]] = []
    part_start: int | None = None
    preamble_end = end
    epilogue = (end, end)
    closed = inexact = reopened = False
    at_dashes: set[int] = set()
    for index in candidates[position:]:
        line = lines[index]
        if line.dash > end:
            break
        # The rest of a line taken is white space, after "--" when closing.
        if boundary is not None and not body.startswith(boundary, line.dash + 2):
            inexact = True
        if line.closing:
            at_dashes.add(line.start)
        if part_start is None:
            preamble_end = line.dash
            part_start = line.start
        elif part_start < line.dash:
            part_end = line.dash
            # RFC 2046 §5.1.1: the line break before a delimiter is its own.
            if body[part_end - 1] == 10:
                part_end -= 1
            if part_end > part_start and body[part_end - 1] == 13:
                part_end -= 1
            if part_end > part_start:
                parts.append((part_start, part_end))
            part_start = line.start
        # A line that ends with "--" closes, unless the boundary does.
        if line.closing and line.key == key:
            if index + 1 < len(lines) and key in (
                lines[index + 1].key,
                lines[index + 1].full,
            ):
                reopened = True
                continue
            closed = True
            line_end = body.find(b"\n", line.dash, end)
            epilogue = (line_end + 1 if line_end >= 0 else end, end)
            break
    if part_start is None:
        return Split([], (start, end), (end, end), False, False, key)
    if not closed and part_start < end:
        parts.append((part_start, end))
    return Split(
        parts,
        (start, preamble_end),
        epilogue,
        True,
        closed,
        key,
        inexact,
        reopened,
        frozenset(at_dashes),
    )


# ---------------------------------------------------------------------------
# Header sections of parts
# ---------------------------------------------------------------------------


def find_end_of_headers(data: bytes, start: int, end: int) -> tuple[int, int] | None:
    """``rspamd_string_find_eoh`` over ``data[start:end]``: the end of the
    header section and the start of the body, or None without an empty
    line. Lines end at CRLF, LF or CR, and a line of white space folds."""
    skip, got_cr, got_lf, got_lf_cr, got_lf_crlf, fws = range(6)
    state = skip
    # The CR of an LF CR ... LF run: the end of the section once it is done.
    section_end = start
    pos = start
    while pos < end:
        char = data[pos]
        if state == got_lf_crlf:
            return section_end, pos
        if state == skip:
            if char == 13:
                state = got_cr
            elif char == 10:
                state = got_lf
        elif state == got_cr:
            if char == 13:
                if pos + 1 >= end or data[pos + 1] != 10:
                    return pos, pos + 1
                # CR CR LF: the LF is read as the second line break.
                state = got_lf
            elif char == 10:
                state = got_lf
            else:
                state = fws if char in _SPACE else skip
        elif state == got_lf:
            if char == 10:
                return pos, pos + 1
            if char == 13:
                section_end = pos
                state = got_lf_cr
            else:
                state = fws if char in _SPACE else skip
        elif state == got_lf_cr:
            if char == 10:
                state = got_lf_crlf
            elif char != 13:
                state = fws if char in _SPACE else skip
        # rspamd goes to got_cr after some CRs here, and stays here after an
        # LF before a space or tab: the next character reads the same.
        elif char == 13:
            if end - pos <= 2:
                return pos, pos + 1
        elif char == 10:
            if end - pos <= 1:
                return pos, pos + 1
            state = got_lf
        elif char not in _WSP:
            state = skip
        pos += 1
    if state == got_lf_crlf:
        return section_end, pos
    return None


# A field name as rspamd takes it: a letter, then anything but ":" and
# white space, then the RFC 5322 §4.5.8 obsolete white space.
_FIELD_RE = re.compile(rb"([A-Za-z][^:\x20\t\n\x0b\x0c\r]*)[ \t]*:")
# A name the stdlib reads as one (RFC 5322 §2.2 ftext).
_STDLIB_NAME_RE = re.compile(rb"[\x21-\x39\x3b-\x7e]+")


def read_part_headers(section: bytes) -> tuple[bytes, list[str]]:
    """Rewrite a part's header section so the stdlib reads its fields as
    rspamd does, and say what was left out.

    Each field is written ``name:value``, its folded lines after it, each
    line ending in CRLF. A line that is not a field, or that continues no
    field, is skipped (``SkippedHeaderLineDefect``), and so is a field whose
    name the stdlib would not read as one. A skipped line holding a NUL
    also gives ``NulInHeaderDefect``: in ``Content-Transfer-Encoding\\0:``,
    a reader that drops the NUL reads the field. The section ends with an
    empty line.
    """
    out: list[bytes] = []
    defects: list[str] = []

    def skip(line: bytes) -> None:
        defects.append("SkippedHeaderLineDefect")
        if b"\x00" in line:
            defects.append("NulInHeaderDefect")

    in_field = False
    for line in re.split(rb"[\r\n]", section):
        if not line or not line.strip(b" \t"):
            continue
        if line[0] in _WSP:
            if in_field:
                out.append(line + b"\r\n")
            else:
                skip(line)
            continue
        match = _FIELD_RE.match(line)
        in_field = bool(match and _STDLIB_NAME_RE.fullmatch(match.group(1)))
        if in_field and match:
            out.append(match.group(1) + b":" + line[match.end() :] + b"\r\n")
        else:
            skip(line)
    out.append(b"\r\n")
    return b"".join(out), defects


def part_sections(body: bytes, start: int, end: int) -> tuple[bytes | None, int]:
    """The header section of the part ``body[start:end]`` and where its body
    starts. A part starting with a line break, or with no empty line, has
    no header section (None)."""
    if body[start] in b"\r\n":
        return None, start + (2 if body[start : start + 2] == b"\r\n" else 1)
    found = find_end_of_headers(body, start, end)
    if found is None:
        return None, start
    return body[start : found[0]], found[1]


# ---------------------------------------------------------------------------
# Transfer encodings
# ---------------------------------------------------------------------------

_TRANSFER_ENCODINGS = {
    "7bit": "7bit",
    "8bit": "8bit",
    "binary": "8bit",
    "quoted-printable": "quoted-printable",
    "base64": "base64",
    "base-64": "base64",
    "uuencode": "uuencode",
    "x-uuencode": "uuencode",
    "x-uue": "uuencode",
}


def transfer_encoding(values: list[str]) -> str | None:
    """The first of the ``Content-Transfer-Encoding`` values that names an
    encoding rspamd knows, or None. A value is read without its comments
    (``_strip_comments``), lowercased and stripped of ``` \\t;,.+-#!`~'```
    at both ends, so ``base64;`` and ``base64 (c)`` are base64, and
    ``ba(c)se64`` is no known encoding: rspamd then scans the body as it
    is."""
    for value in values:
        known = _TRANSFER_ENCODINGS.get(
            _ascii_lower(_strip_comments(value)).strip(" \t;,.+-#!`~'")
        )
        if known:
            return known
    return None


def _strip_comments(value: str) -> str:
    """``rspamd_mime_cte_strip_comments`` (rspamd 4.3.3): the value without
    its comments, which nest, and with one space for each run of white
    space and comments between two tokens. It ends before the token that
    would take it past 127 characters."""
    out: list[str] = []
    size = depth = pos = 0
    separated = False
    while pos < len(value):
        char = value[pos]
        if depth:
            if char == "\\" and pos + 1 < len(value):
                pos += 1
            elif char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
        elif char == "(":
            depth = 1
            separated = True
        elif char in _SPACE_CHARS:
            separated = True
        else:
            space = separated and size > 0
            if size + (2 if space else 1) >= 128:
                break
            if space:
                out.append(" ")
                size += 1
            out.append(char)
            size += 1
            separated = False
        pos += 1
    return "".join(out)


def looks_base64(data: bytes) -> bool:
    """``rspamd_mime_data_looks_base64``: lines of base64 characters only,
    with no space or tab between two of them on a line."""
    seen = False
    for line in re.split(rb"[\r\n]", data):
        stripped = line.strip(b" \t")
        if not stripped:
            continue
        if not re.fullmatch(rb"[A-Za-z0-9+/=]+", stripped):
            return False
        seen = True
    return seen


def decode_base64(data: bytes) -> bytes:
    """``base64_decode_ref``: what rspamd scans of a base64 body.

    Each byte is written as soon as its bits are read, so an incomplete
    group still gives one or two. A ``=`` ends the data only where padding
    goes at the very end. Anywhere else it, or a character that is not
    base64, makes the decoder skip to the next base64 character and go on
    with the group it was in; after a ``=`` in third place, the character
    following it is dropped and a new group starts.
    """
    return _decode_base64(data)[0]


def _decode_base64(data: bytes) -> tuple[bytes, bool]:
    """``decode_base64``, and whether rspamd reports success: not when the
    data ends in what it skips.

    Characters that are not base64 are skipped, and so is a "=" but in two
    places: right after the second character of a group (``_RESET``), where
    it ends the group and the next character is dropped, and last after the
    third. Between two of the first, the base64 characters decode as the
    stdlib decodes them.
    """
    out = bytearray()
    size = len(data)
    pos = 0
    while reset := _RESET.match(data, pos):
        out += binascii.a2b_base64(
            _base64_chars(data, pos, reset.start("equals")) + b"=="
        )
        dropped = reset.group("dropped")
        if not dropped or (dropped == b"=" and reset.end() == size):
            return bytes(out), True
        pos = reset.end()
    chars = _base64_chars(data, pos, size)
    left = len(chars) % 4
    out += binascii.a2b_base64(chars[: len(chars) - (left == 1)] + _PADDING[left])
    if pos == size:
        # Nothing, or a character dropped after a "=".
        return bytes(out), size == 0
    if data[-1] in _BASE64_ALPHABET:
        return bytes(out), True
    # A "=" last, in fourth place, ends the data.
    return bytes(out), (data[-1] == 61 and left == 3 and data[-2] in _BASE64_ALPHABET)


_BASE64_ALPHABET = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
_NOT_BASE64 = bytes(sorted(set(range(256)) - set(_BASE64_ALPHABET)))
# The padding of the base64 characters left over, the stdlib's way: one
# character gives no byte, and is left out.
_PADDING = {0: b"", 1: b"", 2: b"==", 3: b"="}
_C = rb"[A-Za-z0-9+/]"
_SKIPPED = rb"[^A-Za-z0-9+/]*+"
# From the start of a group, up to the first "=" right after the second
# character of one, and the character the decoder drops after it.
_RESET = re.compile(
    rb"(?:%(s)s%(c)s%(s)s%(c)s(?!=)%(s)s%(c)s%(s)s%(c)s)*+%(s)s%(c)s%(s)s%(c)s"
    rb"(?P<equals>=)(?P<dropped>[\s\S])?" % {b"s": _SKIPPED, b"c": _C}
)


def _base64_chars(data: bytes, start: int, end: int) -> bytes:
    return data[start:end].translate(None, _NOT_BASE64)


def decode_quoted_printable(data: bytes) -> bytes:
    """``rspamd_decode_qp_buf``: what rspamd scans of a quoted-printable
    body. A ``=`` before a line break is dropped with it, and one before two
    hex digits gives their byte. Any other ``=`` stays with what follows it
    (``==41`` is ``==41``, ``=4x`` is ``=4x``), but for ``=`` and one hex
    digit ending the body, which are dropped. Nothing else changes: trailing
    white space is kept."""
    return binascii.a2b_qp(_QP_REWRITE.sub(_QP_REWRITTEN, data))


# The escapes the stdlib decodes otherwise than rspamd, each rewritten into
# one it decodes as rspamd does: the stdlib reads "==" as "=", and drops
# what follows "=" CR up to the next LF. The others hold no "=" past the
# first, so the escapes found are where rspamd reads them.
_QP_REWRITE = re.compile(
    rb"(?P<pair>==)"
    rb"|(?P<equals>=)(?P<hex>[0-9A-Fa-f])="
    rb"|=\r(?!\n)"
    rb"|(?P<last>=)\Z"
    rb"|=[0-9A-Fa-f]\Z"
)
_QP_REWRITTEN = (
    rb"\g<pair>\g<pair>"
    rb"\g<equals>\g<equals>\g<hex>\g<equals>\g<equals>"
    rb"\g<last>\g<last>"
)


def decode_uuencode(data: bytes) -> bytes | None:
    """``rspamd_decode_uue_buf``: what rspamd scans of a uuencoded body, or
    None when it scans the body as it is.

    The body must start, after line breaks, with ``begin `` or
    ``begin-base64 `` and that line, at least 14 bytes in all; the data of
    ``begin-base64`` is base64. Each next line gives as many bytes as its
    first character says and its length allows, up to a line whose count
    is 0. A character outside 0x20-0x60 among those read makes the whole
    body undecodable.
    """
    begin = _UU_BEGIN.match(data)
    if not begin or len(data) - begin.start("begin") < 14:
        return None
    if begin.group("base64"):
        decoded, ok = _decode_base64(data[begin.end() :])
        return decoded if ok else None
    out = bytearray()
    for line in _LINE_BREAKS.split(data[begin.end() :]):
        count = (line[0] - 32) & 63 if line else 0
        if count == 0:
            break
        # Whole groups of 4 characters give 3 bytes; then a last group gives
        # as many as are left, but for its last character's.
        groups = min(count // 3, (len(line) - 1) // 4)
        rest = max(0, min(count - 3 * groups, len(line) - 4 * groups - 2))
        if groups or rest:
            # The stdlib reads the same characters for the same bytes.
            chars = line[1 : 1 + 4 * groups + (rest + 1 if rest else 0)]
            try:
                out += binascii.a2b_uu(bytes((32 + 3 * groups + rest,)) + chars)
            except binascii.Error:
                return None
    return bytes(out)


# The first line, and the line breaks around it.
_UU_BEGIN = re.compile(
    rb"[\r\n]*+(?P<begin>begin(?P<base64>-base64)? )[^\r\n]*+[\r\n]*+"
)
_LINE_BREAKS = re.compile(rb"[\r\n]+")
