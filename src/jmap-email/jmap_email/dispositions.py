"""Content-Disposition and attachment names.

We take an attachment's name only from headers that follow RFC 2045, 2183
and 2231 strictly, because those are the only ones every parser (rspamd
included) reads the same way. That means: at most one
``Content-Disposition`` and one ``Content-Type`` field, each a type then
``; attribute=value`` parameters with a token or quoted-string value; the
name given as a plain value, as a ``*=`` value, or as ``*0``, ``*1``...
pieces; RFC 2047 encoded words only in a quoted value made of nothing
else. Anything else leaves the attachment unnamed.

Names are decoded only in a charset of ``charsets.CHARSETS``, so the
extension we show is the one rspamd checked.
"""

import re
from typing import NamedTuple

from . import charsets, encoded_words
from .filenames import sanitize_filename
from .multipart import PARAM, PARAMS, QUOTED_PAIR, TOKEN

_DISPOSITION = re.compile(rb" *(?P<type>" + TOKEN + rb") *" + PARAMS)
_CONTENT_TYPE = re.compile(rb" *" + TOKEN + rb"/" + TOKEN + rb" *" + PARAMS)

# RFC 2231 §7: ``charset'language'data``, then the later encoded pieces. The
# data must not be empty: rspamd skips a first piece without data.
_EXTENDED = re.compile(rb"([^']*)'[A-Za-z0-9-]*'((?:%[0-9A-Fa-f]{2}|[^%'*])+)")
_ENCODED = re.compile(rb"(?:%[0-9A-Fa-f]{2}|[^%'*])*")
_PERCENT = re.compile(rb"%([0-9A-Fa-f]{2})")
_PIECE = re.compile(rb"\*(0|[1-9][0-9]{0,2})(\*?)")

# A value made only of RFC 2047 encoded words separated by spaces.
_WORD = rb"=\?[^?*\s]+\?[BbQq]\?[^?\s]+\?="
_WORDS = re.compile(_WORD + rb"(?: +" + _WORD + rb")*")

# A decoded name holding either is unnamed: a control is shown differently
# by each reader, and a "=?" left over is a word some readers decode. Encoded
# words only leave white space controls: they make the others "?".
_UNREAD = re.compile(r"[\x00-\x1f\x7f-\x9f]|=\?")
_MENTIONS_NAME = re.compile("name", re.IGNORECASE)


class _Param(NamedTuple):
    # Lowercased.
    attribute: bytes
    # Unquoted.
    value: bytes
    quoted: bool


class _Field(NamedTuple):
    type: str
    params: list[_Param]


def _field(fields: list[str], grammar: re.Pattern[bytes]) -> _Field | None:
    """The parsed field when ``fields`` (unfolded) holds exactly one that
    matches ``grammar``; else None."""
    if len(fields) != 1:
        return None
    match = grammar.fullmatch(fields[0].encode("utf-8", "surrogateescape"))
    if match is None:
        return None
    params = []
    for param in PARAM.finditer(match["params"]):
        attribute, value = param.groups()
        quoted = value.startswith(b'"')
        if quoted:
            value = QUOTED_PAIR.sub(rb"\1", value[1:-1])
            if not _is_utf8(value):
                # rspamd stops parsing the field at invalid UTF-8.
                return None
        params.append(_Param(attribute.lower(), value, quoted))
    kind = match.groupdict().get("type") or b""
    return _Field(kind.lower().decode("ascii"), params)


def _is_utf8(data: bytes) -> bool:
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _text(data: bytes, label: bytes) -> str | None:
    """``data`` decoded from charset ``label``; None if it cannot be
    decoded (``charsets.read``) or holds a control or ``=?``."""
    text = charsets.read(data, label.decode("ascii", "replace"))
    return None if text is None or _UNREAD.search(text) else text


def _plain(value: bytes) -> str | None:
    if _WORDS.fullmatch(value):
        # A word that could not be decoded is left as written, so its "=?"
        # makes the name unnamed below.
        text = encoded_words.decode(value)
        return None if _UNREAD.search(text) else text
    return _text(value, b"utf-8")


def _unpercent(data: bytes) -> bytes:
    return _PERCENT.sub(lambda match: bytes((int(match[1], 16),)), data)


def _extended(param: _Param) -> str | None:
    match = _EXTENDED.fullmatch(param.value)
    if param.quoted or match is None:
        return None
    return _text(_unpercent(match[2]), match[1])


def _pieces(pieces: dict[int, _Param]) -> str | None:
    """The name from RFC 2231 §3 pieces; None unless they are numbered 0
    to n, and encoded (``*0*=``) only when piece 0 is."""
    if sorted(pieces) != list(range(len(pieces))):
        return None
    first = pieces[0]
    if not first.attribute.endswith(b"*"):
        if any(piece.attribute.endswith(b"*") for piece in pieces.values()):
            return None
        return _plain(b"".join(pieces[n].value for n in range(len(pieces))))
    match = _EXTENDED.fullmatch(first.value)
    if first.quoted or match is None:
        return None
    data = bytearray(_unpercent(match[2]))
    for n in range(1, len(pieces)):
        piece = pieces[n]
        if piece.attribute.endswith(b"*"):
            if piece.quoted or not _ENCODED.fullmatch(piece.value):
                return None
            data += _unpercent(piece.value)
        elif piece.value.isascii():
            data += piece.value
        else:
            return None
    return _text(bytes(data), match[1])


def _readings(params: list[_Param], base: bytes) -> tuple[list[str | None], bool]:
    """Each value of parameter ``base`` decoded, plain ones first, the
    RFC 2231 pieces joined into one value (the first of each number); None
    for a value that cannot be decoded. Also whether an attribute appears
    twice."""
    own = [p for p in params if p.attribute.partition(b"*")[0] == base]
    twice = len({p.attribute for p in own}) != len(own)
    plain: list[str | None] = []
    readings: list[str | None] = []
    pieces: dict[int, _Param] = {}
    for param in own:
        rest = param.attribute[len(base) :]
        piece = _PIECE.fullmatch(rest)
        if not rest:
            plain.append(_plain(param.value))
        elif rest == b"*":
            readings.append(_extended(param))
        elif piece and int(piece[1]) not in pieces:
            pieces[int(piece[1])] = param
        else:
            readings.append(None)
    if pieces:
        readings.append(_pieces(pieces))
    return plain + readings, twice


def _name(field: _Field | None, base: bytes) -> str | None:
    """The name in ``field``: "" if it has none, None if it cannot be read
    safely. When a plain and an RFC 2231 value differ but share their
    extension, the RFC 2231 one (RFC 6266 §4.3)."""
    if field is None:
        return None
    found, twice = _readings(field.params, base)
    readings = [reading for reading in found if reading is not None]
    if twice or len(readings) != len(found):
        return None
    if len(set(readings)) <= 1:
        return readings[0] if readings else ""
    if len(readings) == 2 and "" not in readings:
        if checked_extension(readings[0]) == checked_extension(readings[1]):
            return readings[1]
    return None


class Disposition(NamedTuple):
    """The ``Content-Disposition`` of a part."""

    # ``inline`` or ``attachment``; None without the field. An unknown type
    # or a malformed field counts as ``attachment`` (RFC 2183 §2.8).
    type: str | None
    # None when there is no name or it cannot be read safely.
    filename: str | None
    # Whether a field mentions a name, even one we did not read.
    named: bool


def read(disposition_fields: list[str], type_fields: list[str]) -> Disposition:
    """The disposition of a part, from its ``Content-Disposition`` and
    ``Content-Type`` fields, unfolded. The name is the ``filename`` of
    ``Content-Disposition``, else the ``name`` of ``Content-Type``."""
    fields = disposition_fields + type_fields
    named = any(_MENTIONS_NAME.search(field) for field in fields)
    kind = None
    filename: str | None = ""
    if disposition_fields:
        disposition = _field(disposition_fields, _DISPOSITION)
        inline = disposition is not None and disposition.type == "inline"
        kind = "inline" if inline else "attachment"
        filename = _name(disposition, b"filename")
    if len(type_fields) > 1:
        # At most one Content-Type, even when the name is not in it.
        filename = None
    elif filename == "" and type_fields:
        filename = _name(_field(type_fields, _CONTENT_TYPE), b"name")
    return Disposition(kind, filename or None, named)


def names(disposition_fields: list[str], type_fields: list[str]) -> set[str]:
    """Every name some reader may pick: each ``filename`` value of each
    well-formed ``Content-Disposition`` and each ``name`` value of each
    well-formed ``Content-Type``, RFC 2231 pieces joined."""
    out: set[str | None] = set()
    for fields, grammar, base in (
        (disposition_fields, _DISPOSITION, b"filename"),
        (type_fields, _CONTENT_TYPE, b"name"),
    ):
        for value in fields:
            field = _field([value], grammar)
            if field is not None:
                out.update(_readings(field.params, base)[0])
    return {name for name in out if name}


def has_unread_name(disposition_fields: list[str], type_fields: list[str]) -> bool:
    """Whether a field gives a name ``names`` leaves out: it is malformed and
    mentions one, or a value in it cannot be decoded. A lenient reader may
    still read it (rspamd takes ``filename=a[1].eml``)."""
    for fields, grammar, base in (
        (disposition_fields, _DISPOSITION, b"filename"),
        (type_fields, _CONTENT_TYPE, b"name"),
    ):
        for value in fields:
            field = _field([value], grammar)
            if field is None:
                if _MENTIONS_NAME.search(value):
                    return True
            elif None in _readings(field.params, base)[0]:
                return True
    return False


def served_name(filename: str) -> str | None:
    """``filename`` sanitized (``sanitize_filename``). If sanitizing changed
    the extension away from the one rspamd checked (``mime_types.lua``),
    its dots become "_": sanitizing turns a fullwidth ``ｅｘｅ`` into
    ``exe`` and drops the invisible character in ``e<ZWSP>xe``, rspamd
    does neither."""
    name = sanitize_filename(filename)
    if name is None:
        return None
    _, dot, extension = name.rpartition(".")
    if dot and extension.encode().lower() != checked_extension(filename):
        return name.replace(".", "_")
    return name


_CHECKED_NAME_MAX = 1024
# Lua's ``[^%s%g]``.
_NOT_SPACE_OR_GRAPH = re.compile(rb"[^\t-\r\x20-\x7e]")
# What ``clean_name`` strips from the end: controls, space, dot, DEL.
_TRAILING = bytes(range(0x21)) + b".\x7f"


def checked_extension(filename: str) -> bytes | None:
    """The lowercased extension rspamd checks for ``filename``
    (``check_filename``, ``gen_extension``): taken from its last 1024
    bytes, after undoing percent escapes, turning each byte that is not
    ASCII white space or printable into "?", and stripping what Windows
    drops at the end (dots, spaces, ``::$DATA``)."""
    data = _unpercent(filename.encode()[-_CHECKED_NAME_MAX:])
    data = _NOT_SPACE_OR_GRAPH.sub(b"?", data)
    while True:
        stripped = data.rstrip(_TRAILING)
        if stripped[-7:].lower() == b"::$data":
            stripped = stripped[:-7]
        if stripped == data:
            break
        data = stripped
    parts = data.split(b".")
    return parts[-1].lower() if len(parts) > 1 else None
