"""
RFC 5322 / MIME parser producing a JMAP Email object (RFC 8621 §4).

Lenient by design: real-world inbound MIME comes from every MTA on the
planet and routinely violates RFC 5322 / 5321 / 2045 / 2046 / 2047 / 2231.
We split the MIME tree and decode Content-Transfer-Encoding ourselves, as
rspamd reads them, recovering what we can from damage; the stdlib
``compat32`` policy only reads header fields. Address fields are the
exception: they have one reading or give no address (see "Address lists"
below). Strict outbound
composition is the composer's job (see ``composer.py`` and ``README.md``
— strict compose, lenient parse).

**Defense posture**: this parser must be hardened standalone. SMTP-in
is not the only feed — EML uploads, mbox / PST / IMAP imports,
forwards, drafts, etc. all reach this code directly without any
SMTP-layer normalization. Anything we want to defend against (bare-LF
end-of-DATA, NUL in headers, MIME bombs, smuggling, header injection)
must be guarded here, not assumed upstream.
"""

import base64
import codecs
import hashlib
import logging
import os
import re
import unicodedata
from collections import Counter, defaultdict
from datetime import datetime
from datetime import timezone as dt_timezone
from email import policy as email_policy
from email.errors import HeaderParseError
from email.header import decode_header as _stdlib_decode_header
from email.message import (
    Message,
    _parseparam,  # ty: ignore[unresolved-import]
)
from email.parser import BytesParser
from email.utils import (
    collapse_rfc2231_value,
    parsedate_to_datetime,
)
from typing import Any, cast

from . import multipart
from .addresses import ascii_lower, is_valid_addr_spec
from .filenames import sanitize_filename
from .header_section import read_header_section
from .options import DEFAULT_PARSE_OPTIONS, ParseOptions
from .preview import preview_text
from .types import EmailAddress, EmailBodyPart, JmapEmail

# Resource caps and their provenance live on
# :class:`jmap_email.options.ParseOptions`; per-call overrides go through
# the ``options=`` keyword. Read ``DEFAULT_PARSE_OPTIONS`` where no
# per-call bundle is in scope.
#
# ``message/rfc822`` nesting has no cap: a ``message/*`` part is kept as the
# bytes sent, never parsed, so a chain of nested forwards costs no recursion.
# Multipart nesting recurses once per level, up to ``max_mime_nesting_depth``.

# Characters stripped from decoded display-names before they are
# surfaced. Header-injection vector: a downstream consumer that re-
# emits the display name (e.g. into an outbound forward / DSN) would
# otherwise smuggle a new header line. Same threat-model class as
# Apache James CVE-2024-21742 / Python CVE-2024-6923 on the compose
# side. Matches the composer's ``_HEADER_INJECTION_CHARS`` list: all
# C0 controls except TAB, plus DEL, NEL, and the U+2028 / U+2029
# Unicode line/paragraph separators.
_NAME_INJECTION_CHARS = (
    "".join(chr(c) for c in range(0x00, 0x20) if c != 0x09) + "\x7f\x85\u2028\u2029"
)

# Bidi embeddings, overrides and isolates (Trojan Source, CVE-2021-42574):
# they reverse how the text around them reads, so "invoice\u202efdp.exe" shows
# as "invoiceexe.pdf". Removed from names and subjects. The marks (LRM, RLM,
# ALM) stay: right-to-left text needs them and they cannot reverse a run.
_BIDI_CONTROLS = "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"

# What display names lose. Also the C1 controls, which act on a terminal as
# C0 ones do. Public so a store can clean the names it kept from before.
UNSAFE_NAME_CHARACTERS = (
    _NAME_INJECTION_CHARS + "".join(map(chr, range(0x80, 0xA0))) + _BIDI_CONTROLS
)
_NAME_INJECTION_TABLE = str.maketrans("", "", UNSAFE_NAME_CHARACTERS)

# A subject is shown on one line: each run of line breaks and tabs, with the
# spaces around it, becomes one space. A line break left in would give a push
# notification a second line of the sender's choosing. Each run of white space
# is read once: a leading ``[ ]*`` would rescan a run of spaces from each of
# them (seconds for a 100 KB subject).
_SUBJECT_SPACE_RUN_RE = re.compile("[ \t\n\x0b\x0c\r\x85\u2028\u2029]+")


def _one_line(text: str) -> str:
    return _SUBJECT_SPACE_RUN_RE.sub(
        lambda run: " " if run.group().strip(" ") else run.group(), text
    )


# The other C0 and C1 controls and DEL, which no subject needs and which
# act on a terminal that prints a log line holding them.
_SUBJECT_STRIPPED_TABLE = str.maketrans(
    "",
    "",
    "".join(chr(c) for c in (*range(0x00, 0x20), 0x7F, *range(0x80, 0xA0)))
    + _BIDI_CONTROLS,
)

logger = logging.getLogger(__name__)

# Stdlib ``compat32`` is the lenient end of the policy spectrum: it
# returns raw header strings rather than parsed structured objects, and
# tolerates the malformed input that ``policy.default`` would surface
# as defects-into-exceptions. We pair it with raw-header access (see
# ``parse_email``) so non-ASCII 8-bit headers — surrogate-
# escaped by the BytesFeedParser into the raw store — get reassembled
# back to UTF-8 instead of being mangled into U+FFFD by the public
# ``Message.items()`` view.
_PARSE_POLICY = email_policy.compat32


# ─── The MIME tree ───
#
# The stdlib reads each header section. Where a multipart body splits, which
# lines of a part's header section are fields, and how a part's body is
# decoded are read here as rspamd reads them (see ``multipart``), so the
# parts shown are the parts the spam filter scanned. Each multipart part
# gets the list of its parts as payload, each leaf its body as the stdlib
# keeps it (bytes as ASCII, surrogate escaped), so the rest of the parser
# walks stdlib ``Message`` objects as before.


class _Part(Message):
    """A stdlib message whose parts were split by ``_fill``.

    With several ``Content-Type`` fields, reading one returns the field
    rspamd takes, so the stdlib types the part as it does.
    """

    def __init__(self, policy=_PARSE_POLICY):
        super().__init__(policy)
        self.chosen_content_type: str | None = None
        # The ``Content-Type`` taken, as rspamd reads it.
        self.media: multipart.MediaType | None = None
        # The delimiter key a multipart part was split with.
        self.boundary_key: bytes | None = None
        # The transfer encoding rspamd decodes the part with, if any, and the
        # body of a leaf part as sent.
        self.transfer_encoding: str | None = None
        self.raw_body = b""
        self.structure_defects: list[str] = []

    def get(self, name, failobj=None):
        if self.chosen_content_type is not None and name.lower() == "content-type":
            return self.chosen_content_type
        return super().get(name, failobj)


_HEADER_PARSER = BytesParser(_class=_Part, policy=_PARSE_POLICY)


def _parse_headers(section: bytes) -> _Part:
    """A part holding the fields of ``section`` and no payload yet."""
    return cast(_Part, _HEADER_PARSER.parsebytes(section, headersonly=True))


def _field_values(part: _Part, name: str) -> list[str]:
    """The values of the ``name`` fields of ``part``, as written."""
    return [str(v) for k, v in part.raw_items() if k.lower() == name]


def _unfold(value: str) -> str:
    """A header value as rspamd holds it: a line break and the white space
    after it are a space, and a NUL is dropped."""
    return re.sub(r"[\r\n][\r\n \t\v\f]*", " ", value).replace("\x00", "")


def _choose_content_type(part: _Part) -> multipart.MediaType | None:
    """The ``Content-Type`` field rspamd takes: the first that has a type,
    unless a later one is multipart. Set on ``part`` when it has several."""
    values = _field_values(part, "content-type")
    chosen: tuple[str, multipart.MediaType] | None = None
    for value in values:
        media = multipart.media_type(_unfold(value))
        if media is not None and (chosen is None or media.type == "multipart"):
            chosen = (value, media)
    if chosen is None:
        return None
    if len(values) > 1:
        part.chosen_content_type = chosen[0]
    return chosen[1]


# RFC 2046 §5.1.1 ``boundary``: 1 to 70 ``bchars``, the last not a space.
_BOUNDARY_RE = re.compile(r"[0-9A-Za-z'()+_,\-./:=? ]{0,69}[0-9A-Za-z'()+_,\-./:=?]")


class _Tree:
    """The body a message's parts are cut from, its delimiter lines (found
    once, when there is a multipart), and how many parts were made."""

    def __init__(self, body: bytes, options: ParseOptions):
        self.body = body
        self.options = options
        # The message is one, as the walks over the parts count it.
        self.parts = 1
        self.delimiters: multipart.Delimiters | None = None


def _fill(
    part: _Part,
    tree: _Tree,
    start: int,
    end: int,
    depth: int,
    inherited: str | None = None,
) -> None:
    """Give ``part`` its payload: the parts of ``tree.body[start:end]`` when
    it is multipart, else that text.

    Past ``max_mime_nesting_depth`` or ``max_mime_parts``, a multipart part
    has no parts: its content is not shown, as an attachment or otherwise.

    A part without ``Content-Transfer-Encoding`` takes the ``inherited`` one
    of the multipart it is in, as rspamd does: always for a multipart part,
    which passes it on, and for a leaf only base64, when its body has the
    form of base64.
    """
    encodings = _field_values(part, "content-transfer-encoding")
    if encodings:
        part.transfer_encoding = multipart.transfer_encoding(
            [_unfold(v) for v in encodings]
        )
    media = part.media = _choose_content_type(part)
    if media is None or media.type != "multipart":
        data = part.raw_body = tree.body[start:end]
        if not encodings and inherited == "base64" and multipart.looks_base64(data):
            part.transfer_encoding = inherited
        part.set_payload(data.decode("ascii", "surrogateescape"))
        return
    if not encodings:
        part.transfer_encoding = inherited
    children: list[Message] = []
    # A list payload is how the stdlib holds parts; typeshed leaves it out.
    part.set_payload(cast(Any, children))
    if depth > tree.options.max_mime_nesting_depth:
        return
    written = multipart.boundary(media)
    if any(multipart.is_boundary_piece(param.name) for param in media.params):
        # Readers join the pieces differently when one is missing, repeated
        # or percent-encoded.
        part.structure_defects.append("BoundaryContinuationDefect")
    if "=?" in written:
        # rspamd's decoder reads a damaged encoded word otherwise.
        part.structure_defects.append("EncodedWordInBoundaryDefect")
        written = decode_rfc2047_header(written)
    # rspamd turns a tab into a space, a control character into "?".
    declared = multipart.sanity_checked(written)
    key = multipart.delimiter_key(declared) if declared else None
    if key is None:
        # rspamd takes the first delimiter line as the boundary.
        part.structure_defects.append("NoBoundaryInMultipartDefect")
        if any(param.name.startswith("boundary*") for param in media.params):
            # rspamd then joins whatever the RFC 2231 values hold, which we
            # do not.
            part.structure_defects.append("UnreadableBoundaryDefect")
    elif not _BOUNDARY_RE.fullmatch(written):
        part.structure_defects.append("InvalidBoundaryDefect")
    if tree.delimiters is None:
        tree.delimiters = multipart.Delimiters(tree.body)
    exact = declared.encode("utf-8", "surrogateescape") if declared else None
    found = multipart.split(tree.delimiters, start, end, key, exact)
    part.boundary_key = found.key
    if not found.found:
        part.structure_defects.append("StartBoundaryNotFoundDefect")
        return
    if not found.closed:
        part.structure_defects.append("CloseBoundaryNotFoundDefect")
    if found.inexact:
        part.structure_defects.append("InexactDelimiterDefect")
    if found.reopened:
        part.structure_defects.append("DelimiterAfterCloseDefect")
    part.preamble = tree.body[slice(*found.preamble)].decode("ascii", "surrogateescape")
    part.epilogue = tree.body[slice(*found.epilogue)].decode("ascii", "surrogateescape")
    for part_start, part_end in found.parts:
        if tree.parts >= tree.options.max_mime_parts:
            break
        tree.parts += 1
        section, body_start = multipart.part_sections(tree.body, part_start, part_end)
        child = _Part()
        if section is not None:
            if part_start in found.at_dashes:
                # The rest of the delimiter line, not a line of the sender's.
                section = section[2:]
            fields, defects = multipart.read_part_headers(section)
            child = _parse_headers(fields)
            child.structure_defects.extend(defects)
        if media.subtype == "digest":
            # RFC 2046 §5.1.5.
            child.set_default_type("message/rfc822")
        _fill(child, tree, body_start, part_end, depth + 1, part.transfer_encoding)
        children.append(child)


def _read_message(
    raw: bytes, options: ParseOptions = DEFAULT_PARSE_OPTIONS
) -> tuple[_Part, list[str]]:
    """The MIME tree of ``raw`` and the defects of its header section.

    The header section, read as DKIM verifiers read it and rewritten into
    fields the stdlib takes as they are, goes to the stdlib under compat32;
    the body is split by ``_fill``.
    """
    section, body, section_defects = read_header_section(raw)
    message = _parse_headers(section)
    _fill(message, _Tree(body, options), 0, len(body), 0)
    return message, section_defects


def _strip_nul_bytes(text: str) -> str:
    """Strip NUL bytes from text.

    PostgreSQL text fields cannot store NUL (0x00) bytes.
    This char is used to mark the end of a string in C language
    and is not valid in PostgreSQL text fields. Furthermore the
    RFC 5322 section 4 defines it as an obsolete character.
    https://datatracker.ietf.org/doc/html/rfc5322#page-31
    """
    return text.replace("\x00", "") if text else ""


def _repair_surrogate_escaped(text: str) -> str:
    """Repair raw 8-bit header bytes that stdlib decoded via surrogateescape.

    The stdlib ``compat32`` parser stores header bytes that fall outside
    ASCII as Python "lone surrogate" code points (U+DC80..U+DCFF) — the
    standard ``surrogateescape`` error-handler shape. The raw byte
    sequence is recoverable, and most real-world senders that put raw
    8-bit in headers use UTF-8 (e.g. Gmail Takeout's ``X-Gmail-Labels``).
    Round-trip bytes → UTF-8 when possible, fall back to latin-1 so we
    never lose data.
    """
    if not any(0xDC80 <= ord(c) <= 0xDCFF for c in text):
        return text
    try:
        as_bytes = text.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        return text
    try:
        return as_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return as_bytes.decode("latin-1")


# Python text codecs that are no character set: they turn ASCII into
# other text ("\x76" into "v", "xn--" labels), or are Python's own. rspamd
# does not know them and reads the bytes as they are, so a sender naming one
# would show the reader words the filter never saw.
_NOT_CHARSETS = frozenset(
    {"unicode-escape", "raw-unicode-escape", "punycode", "idna", "charmap"}
)


def _text_codec(charset: Any) -> str | None:
    """The codec of a charset named in a message, or None when Python has
    none for it or it is no character set (``_NOT_CHARSETS``)."""
    try:
        info = codecs.lookup(charset)
    except (LookupError, TypeError, ValueError):
        return None
    return info.name if info.name not in _NOT_CHARSETS else None


def decode_rfc2047_header(header_text: str) -> str:
    """Decode RFC 2047 encoded-words in a header value to a single string.

    Wraps :func:`email.header.decode_header` (stdlib) with four
    additional guarantees the bare stdlib helper doesn't give:
    a single string return type (not a list of fragments); recovery
    from ``HeaderParseError`` on malformed base64 inside an encoded-
    word so a single bad ``=?…?b?…?=`` doesn't torpedo the rest of
    the parse; surrogate-escape repair of raw 8-bit bytes left
    by the ``compat32`` policy; and a bound on the input.

    The bound is required: ``decode_header`` pops from the front of a
    list, making it O(n²) in the number of encoded-words. ``parse_email``
    rejects an over-long header value outright, but that check runs over
    ``message.raw_items()`` — the top-level fields only. A MIME *part*
    header is never seen by it, so an attachment filename off a
    sub-part's ``Content-Disposition`` reaches here unbounded and this is
    the only thing standing in front of it.

    A work bound, not a policy limit: it borrows the magnitude of
    ``max_header_value_bytes`` but counts characters, which is what the
    fragment count — and so the cost — actually tracks. Deliberately not
    a ``ParseOptions`` knob: the call site that needs it
    (``_get_part_info``) has no options to thread, and a parameter no
    internal caller can honour is worse than none.

    Folding CRLF+WSP is unfolded to single spaces; other internal
    whitespace runs are preserved.
    """
    if not header_text:
        return ""

    header_text_str = str(header_text)
    cap = DEFAULT_PARSE_OPTIONS.max_header_value_bytes
    if len(header_text_str) > cap:
        logger.warning(
            "decode_rfc2047_header: input exceeds %d characters; truncating", cap
        )
        header_text_str = header_text_str[:cap]
    # Unfold CRLF+WSP (RFC 5322 §2.2.3) before decoding (RFC 2047 §2): a
    # line break inside an encoded word is text, not a fold.
    header_text_str = re.sub(r"\r?\n[ \t]+", " ", header_text_str)
    # Stdlib's ``email.header.decode_header`` returns a list of
    # ``(decoded_string, charset)`` pairs (charset is ``None`` when the
    # fragment was not encoded). It raises ``HeaderParseError`` on
    # malformed base64 inside an encoded-word — recover by passing the
    # raw text through with surrogate-repair so the rest of the header
    # survives.
    try:
        decoded_parts = _stdlib_decode_header(header_text_str)
    except HeaderParseError:
        return _repair_surrogate_escaped(header_text_str)

    result_parts = []
    for part, charset in decoded_parts:
        if isinstance(part, bytes):
            # Decode bytes using charset or fallbacks
            if not charset or charset == "unknown-8bit":
                result_parts.append(part.decode("utf-8", errors="replace"))
            else:
                codec = _text_codec(charset) or "utf-8"
                try:
                    result_parts.append(part.decode(codec, errors="replace"))
                except (LookupError, ValueError):
                    # The charset is sender-controlled: ``LookupError`` for a
                    # codec that is not a text encoding (``rot13``),
                    # ``ValueError`` for one that refuses every call
                    # (``undefined`` raises a bare ``UnicodeError``).
                    result_parts.append(part.decode("utf-8", errors="replace"))
        else:
            # Part is already a string. Repair surrogate-escaped 8-bit
            # (see ``_repair_surrogate_escaped``).
            result_parts.append(_repair_surrogate_escaped(part))

    # Internal multi-space / TAB runs are preserved so callers needing
    # spec-precise text get it; line breaks and controls are removed by
    # ``_clean_display_name`` and ``_jmap_subject``, not by this generic
    # decoder.
    return "".join(result_parts)


def _strip_cfws(value: str) -> str:
    """Strip RFC 5322 CFWS (comments + folding white space) from ``value``.

    Comments are ``(...)`` blocks that may nest per RFC 5322 §3.2.3.
    We walk the string tracking paren depth and drop any character at
    depth >= 1 along with the parens themselves. Folding white space
    (CRLF + WSP, plus the post-encoded-word collapse of consecutive
    whitespace) is reduced to a single space.

    Used to normalise ``messageId`` / ``inReplyTo`` / ``references``
    (RFC 8621 §4.1.2.1 "Comments and/or folding white space (CFWS) and
    surrounding angle brackets are removed") and ``Content-ID``
    (same requirement, §4.1.4).
    """
    out: list[str] = []
    depth = 0
    i = 0
    n = len(value)
    while i < n:
        ch = value[i]
        if ch == "\\" and i + 1 < n and depth >= 1:
            # quoted-pair inside a comment — skip the backslash and the
            # escaped char so the consumed content stays inside the
            # comment (it would otherwise leak ``)``s out).
            i += 2
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")" and depth >= 1:
            depth -= 1
            i += 1
            continue
        if depth >= 1:
            i += 1
            continue
        out.append(ch)
        i += 1
    # Collapse folding WSP (any run of whitespace) to a single SP, then
    # strip leading/trailing.
    return re.sub(r"\s+", " ", "".join(out)).strip()


def _strip_name_quotes(name: str) -> str:
    """
    Strip surrounding single quotes from display names.

    Some clients quote display names with ``'…'`` instead of ``"…"``.
    Only the outermost quote at each end is removed, so internal
    apostrophes survive (``O'Brien``).
    """
    if name.startswith("'"):
        name = name[1:]
    if name.endswith("'"):
        name = name[:-1]
    return name


def _clean_display_name(name: str) -> str:
    """Decode a display name and make it safe to show.

    RFC 2047 encoded-words are decoded, single quotes around the name go
    away, and header-injection characters (CR/LF/NUL/NEL/U+2028/U+2029 and
    the other C0 controls except TAB) are removed: a consumer that writes
    the name into an outbound header would otherwise add a header line.
    Same class as Apache James CVE-2024-21742 / CPython CVE-2024-6923.
    C1 controls and bidi controls are removed too (see ``_BIDI_CONTROLS``).
    """
    name_decoded = _strip_name_quotes(decode_rfc2047_header(name or ""))
    return name_decoded.translate(_NAME_INJECTION_TABLE).strip()


# ---------------------------------------------------------------------------
# Address lists (RFC 5322 §3.4)
# ---------------------------------------------------------------------------
#
# Every address field goes through ``_parse_address_list``. It reads the
# value once, left to right, and cuts it into entries at the top-level
# separators. An entry gives one mailbox or none: it is never split into
# two mailboxes, and text in display-name position never becomes an
# address. An entry gives a mailbox in two shapes only:
#
# - an addr-spec, with comments around it: ``user@example.com (Name)``;
# - ``[display-name] <addr-spec>`` with nothing but comments and white
#   space after the ``>``. The address is the one in the brackets, the
#   one RFC 5322 §3.4 and DMARC read. A display name that is not an RFC
#   5322 phrase, as in ``victim@bank.com <attacker@evil.co>``, is dropped.
#
# Any other entry gives no address: two angle-addrs, a stray ``<`` or
# ``>``, an unclosed quoted-string, comment, domain-literal or angle-addr.
# Obsolete syntax with a single reading is accepted (RFC 5322 §4): a
# source route, dots in a display name, comments inside an addr-spec.


class _Entry:
    """One entry of an address list, as positions in the scanned value."""

    __slots__ = ("start", "end", "angles", "broken")

    def __init__(self, start: int):
        self.start = start
        self.end = start
        # ``(index of "<", index of ">")`` of each top-level angle-addr.
        self.angles: list[tuple[int, int]] = []
        # Set when the entry cannot be one mailbox, whatever its content.
        self.broken = False


def _scan_address_list(value: str) -> tuple[list[_Entry], list[int], bool]:
    """Cut *value* into entries.

    Returns the entries, the index of each separator, and whether *value*
    holds group syntax. ``,`` separates entries. ``;`` ends a group, and
    separates entries outside one: RFC 5322 does not allow that use, but
    broken senders write ``a@x.com; b@y.com`` and most readers, filters
    included, split there. A ``,`` or ``:`` inside an angle-addr belongs
    to a source route. The group name is not an entry, and the entries of
    a group whose name is not a phrase are broken.

    The scan never looks ahead, so the separators found in a prefix of
    *value* are the separators of *value* in that prefix.
    """
    entries: list[_Entry] = []
    separators: list[int] = []
    has_group = False
    in_group = False
    # Set for a group whose name is not a phrase: its entries give nothing.
    group_broken = False
    in_quote = False
    in_literal = False
    comment_depth = 0
    angle_start = -1
    # Whether the open angle-addr starts with a source route; None before
    # its first character.
    route: bool | None = None
    entry = _Entry(0)

    def close(index: int, next_start: int) -> _Entry:
        entry.end = index
        entries.append(entry)
        separators.append(index)
        following = _Entry(next_start)
        following.broken = in_group and group_broken
        return following

    index = 0
    length = len(value)
    while index < length:
        char = value[index]
        if char == "\\" and (in_quote or in_literal or comment_depth):
            index += 2  # a quoted-pair escapes whatever follows
            continue
        if in_quote:
            in_quote = char != '"'
        elif in_literal:
            in_literal = char != "]"
        elif comment_depth:
            if char == "(":
                comment_depth += 1
            elif char == ")":
                comment_depth -= 1
        elif char == '"':
            in_quote = True
        elif char == "[":
            in_literal = True
        elif char == "(":
            comment_depth = 1
        elif char == "<":
            if angle_start >= 0:
                entry.broken = True
            else:
                angle_start = index
                route = None
        elif char == ">":
            if angle_start >= 0:
                entry.angles.append((angle_start, index))
                angle_start = -1
            else:
                entry.broken = True
        elif angle_start >= 0:
            # Only a source route puts "," inside an angle-addr. Any other
            # separator there means the "<" was never closed: the entry is
            # broken, and the list goes on after the separator.
            if route is None and not char.isspace():
                route = char == "@"
            if char == ";" or (char == "," and not route):
                angle_start = -1
                entry.broken = True
                entry = close(index, index + 1)
        elif char == ",":
            entry = close(index, index + 1)
        elif char == ";":
            entry = close(index, index + 1)
            in_group = group_broken = entry.broken = False
        elif char == ":":
            if in_group:
                entry.broken = True
            else:
                has_group = in_group = True
                group_broken = (
                    entry.broken
                    or bool(entry.angles)
                    or _display_name(value[entry.start : index]) is None
                )
                if group_broken:
                    # Not a group name: reported as an entry that gave nothing.
                    entry.broken = True
                    entry.end = index
                    entries.append(entry)
                entry = _Entry(index + 1)
                entry.broken = group_broken
        index += 1
    if in_quote or in_literal or comment_depth or angle_start >= 0:
        entry.broken = True
    entry.end = length
    entries.append(entry)
    return entries, separators, has_group


def _split_comments(text: str) -> tuple[str, list[tuple[int, int, str]]]:
    """Return *text* with each top-level comment replaced by a space, and
    the comments as ``(index of "(", index of ")", content)``.

    *text* comes from an entry that is not broken, so its quoted-strings,
    domain-literals and comments are closed.
    """
    out: list[str] = []
    comments: list[tuple[int, int, str]] = []
    in_quote = False
    in_literal = False
    depth = 0
    comment_start = 0
    index = 0
    while index < len(text):
        char = text[index]
        if char == "\\" and (in_quote or in_literal or depth):
            if not depth:
                out.append(text[index : index + 2])
            index += 2
            continue
        if depth:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if not depth:
                    content = text[comment_start + 1 : index]
                    comments.append((comment_start, index, content))
                    out.append(" ")
        elif char == "(" and not in_quote and not in_literal:
            depth = 1
            comment_start = index
        else:
            if char == '"' and not in_literal:
                in_quote = not in_quote
            elif char == "[" and not in_quote:
                in_literal = True
            elif char == "]" and not in_quote:
                in_literal = False
            out.append(char)
        index += 1
    return "".join(out), comments


def _unescape(text: str) -> str:
    """Decode the quoted-pairs of a quoted-string or comment content."""
    return re.sub(r"\\(.)", r"\1", text, flags=re.DOTALL)


# RFC 5322 §3.2.3 ``atext`` plus ``.`` (``obs-phrase``) and white space.
_PHRASE_TEXT_RE = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.\-\s\x80-\U0010ffff]")


def _display_name(phrase: str) -> str | None:
    """Return the display name *phrase* holds, or None when it is not a phrase.

    A phrase is words (atoms and quoted-strings) and comments. Anything
    else, such as the ``@`` of ``victim@bank.com``, means the text before
    the angle-addr is not a display name. Comments are kept in the name,
    as most clients show them.
    """
    out: list[str] = []
    in_quote = False
    depth = 0
    index = 0
    while index < len(phrase):
        char = phrase[index]
        if char == "\\" and (in_quote or depth):
            out.append(phrase[index + 1 : index + 2])
            index += 2
            continue
        if in_quote:
            if char == '"':
                in_quote = False
            else:
                out.append(char)
        elif depth:
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
            out.append(char)
        elif char == '"':
            in_quote = True
        elif char == "(":
            depth = 1
            out.append(char)
        elif _PHRASE_TEXT_RE.match(char):
            out.append(char)
        else:
            return None
        index += 1
    return re.sub(r"\s+", " ", "".join(out)).strip()


def _bare_addr_spec(text: str) -> str:
    """Return *text* without its comments and folding white space.

    RFC 5322 §3.2.2 and §4.4 allow CFWS around the words of an addr-spec,
    so white space next to ``.`` or ``@``, or at either end, goes away:
    ``user (c) @ example.com`` gives ``user@example.com``. White space
    between two words stays, and :func:`is_valid_addr_spec` refuses it.
    """
    bare = _split_comments(text)[0]
    out: list[str] = []
    in_quote = False
    in_literal = False
    pending_space = False
    index = 0
    while index < len(bare):
        char = bare[index]
        if char == "\\" and (in_quote or in_literal):
            out.append(bare[index : index + 2])
            index += 2
            continue
        if in_quote or in_literal:
            if (in_quote and char == '"') or (in_literal and char == "]"):
                in_quote = in_literal = False
        elif char.isspace():
            pending_space = True
            index += 1
            continue
        else:
            if pending_space and out and out[-1][-1] not in ".@" and char not in ".@":
                out.append(" ")
            in_quote = char == '"'
            in_literal = char == "["
        pending_space = False
        out.append(char)
        index += 1
    return "".join(out)


def _addr_spec(text: str) -> str | None:
    """Return the address *text* holds, or None when it is not exactly one
    addr-spec."""
    bare = _bare_addr_spec(text)
    return bare if is_valid_addr_spec(bare) else None


def _angle_addr_spec(inner: str) -> str | None:
    """Return the address inside ``<…>``, or None.

    An obsolete source route (RFC 5322 §4.4) goes away:
    ``<@relay.test,@x.test:user@example.com>`` gives ``user@example.com``.
    Each hop must be ``@`` and a domain: anything else, a quote included,
    would let the ``:`` that ends the route sit inside a quoted-string.
    """
    bare = _split_comments(inner)[0].strip()
    if bare.startswith("@"):
        route, colon, bare = bare.partition(":")
        hops = [hop.strip() for hop in route.split(",")]
        if not colon or not all(
            hop.startswith("@") and _addr_spec("x" + hop) for hop in hops
        ):
            return None
    return _addr_spec(bare)


def _entry_mailbox(value: str, entry: _Entry) -> tuple[str, str] | None:
    """Return ``(name, address)`` for *entry*, or None when it gives none."""
    if entry.broken or len(entry.angles) > 1:
        return None
    if not entry.angles:
        text = value[entry.start : entry.end]
        addr = _addr_spec(text)
        if addr is None:
            return None
        # RFC 8621 §4.1.2.3: without a display name, a comment after the
        # addr-spec is the name.
        comments = _split_comments(text)[1]
        in_comment = bytearray(len(text))
        for start, end, _content in comments:
            in_comment[start : end + 1] = b"\x01" * (end + 1 - start)
        last = max(
            (
                i
                for i, char in enumerate(text)
                if not in_comment[i] and not char.isspace()
            ),
            default=-1,
        )
        trailing = [content for start, _end, content in comments if start > last]
        name = _unescape(trailing[0]) if trailing else ""
    else:
        start, end = entry.angles[0]
        if _split_comments(value[end + 1 : entry.end])[0].strip():
            return None
        addr = _angle_addr_spec(value[start + 1 : end])
        if addr is None:
            return None
        name = _display_name(value[entry.start : start]) or ""
    name = _clean_display_name(name)
    if ascii_lower(name) == ascii_lower(addr):
        name = ""
    return name, addr


def _parse_address_list(
    value: str, options: ParseOptions
) -> tuple[list[tuple[str, str]], int, bool, bool]:
    """Parse an address field.

    Returns the ``(name, address)`` of each mailbox, the number of entries
    that gave none, whether the value was cut at the
    ``max_address_list_bytes`` cap, and whether it holds group syntax.
    """
    if not value:
        return [], 0, False, False

    # A value over the cap is cut at its last separator before the cap, so
    # the result is always a subset of what an uncapped parse returns.
    # Cutting mid-entry can manufacture an address: in
    # ``…, ceo@corp.example-junk@attacker.test`` a cut after ``.example``
    # gives exactly ``ceo@corp.example``, which nobody sent. Same idea as
    # Postfix's ``header_address_token_limit``.
    # Measured in octets, as ``max_header_value_bytes`` is: a raw 8-bit byte
    # (surrogate-escaped) is one.
    cap = options.max_address_list_bytes
    try:
        encoded = value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        # A lone surrogate that is no escaped byte, from a caller's string.
        encoded = value.encode("utf-8", "surrogatepass")
    truncated = len(encoded) > cap
    if truncated:
        logger.warning("Address-list header exceeds %d bytes; truncating", cap)
        # A character cut in two is in the last entry, which is dropped.
        value = encoded[:cap].decode("utf-8", "surrogateescape")

    # Raw 8-bit (surrogate-escaped) bytes become real characters. RFC 2047
    # encoded-words are decoded in display names only, once the entry is
    # split: decoding first would let one smuggle ``@``, ``<`` or ``,`` into
    # the structure (PortSwigger, "Splitting the Email Atom", 2024).
    value = _repair_surrogate_escaped(value)

    entries, separators, has_group = _scan_address_list(value)
    if truncated:
        last = separators[-1] if separators else -1
        entries = [entry for entry in entries if entry.end <= last]

    mailboxes: list[tuple[str, str]] = []
    refused = 0
    for entry in entries:
        mailbox = _entry_mailbox(value, entry)
        if mailbox is not None:
            mailboxes.append(mailbox)
        elif entry.broken or _split_comments(value[entry.start : entry.end])[0].strip():
            refused += 1
    return mailboxes, refused, truncated, has_group


def parse_addresses(
    addresses_str: str,
    *,
    options: ParseOptions = DEFAULT_PARSE_OPTIONS,
) -> list[tuple[str, str]]:
    """Parse an address list such as the value of a ``To:`` header.

    Returns the ``(display_name, address)`` of each entry that is one
    mailbox, in order. An entry that is not one mailbox is left out, so
    the result can be shorter than the list: see the module notes above
    ``_scan_address_list`` for what an entry must look like. The
    addresses of a group are returned, the group name is not.

    Pass the raw header value, not one run through
    :func:`decode_rfc2047_header`: display names are decoded once the
    value is split, so an encoded-word cannot add ``@``, ``<`` or ``,``
    to the structure.

    A value over ``options.max_address_list_bytes`` is cut back to its
    last separator before the cap; ``parse_email`` reports that with
    ``AddressListTruncatedDefect``.
    """
    return _parse_address_list(addresses_str, options)[0]


def parse_address(
    address_str: str, *, options: ParseOptions = DEFAULT_PARSE_OPTIONS
) -> tuple[str, str]:
    """Parse a value that must be exactly one mailbox.

    Returns ``(display_name, address)``, or ``("", "")`` when the value is
    anything else: empty, more than one entry, group syntax, or an entry
    :func:`parse_addresses` leaves out. ``options`` gives
    ``max_address_list_bytes``.

    Examples:
        >>> parse_address('user@example.com')
        ('', 'user@example.com')
        >>> parse_address('User <user@example.com>')
        ('User', 'user@example.com')
        >>> parse_address('no-at-sign')
        ('', '')
    """
    mailboxes, refused, truncated, has_group = _parse_address_list(address_str, options)
    if len(mailboxes) != 1 or refused or truncated or has_group:
        return "", ""
    return mailboxes[0]


def parse_date(date_str: str) -> datetime | None:
    """
    Parse date string from email header.

    Args:
        date_str: Date string in RFC 5322 format

    Returns:
        Datetime object or None if parsing fails
    """
    if not date_str:
        return None

    try:
        # Use email.utils which handles RFC 5322 date formats
        return parsedate_to_datetime(date_str)
    except (TypeError, ValueError) as e:
        logger.warning("Could not parse date string '%s': %s", date_str, e)
        return None


# RFC 5322 §3.6: each of these may appear at most once. Real senders
# emit duplicates anyway, and which copy a reader sees is parser-defined.
_RFC5322_SINGLETON_HEADERS = frozenset(
    {
        "date",
        "sender",
        "reply-to",
        "to",
        "cc",
        "bcc",
        "message-id",
        "in-reply-to",
        "references",
        "subject",
    }
)
# RFC 5322 §4.5.3: repeated destination fields are read as one list.
_MERGED_ADDRESS_FIELDS = frozenset({"to", "cc", "bcc"})


def _flatten_param(value: Any) -> str | None:
    """Reduce a ``get_param`` result to a plain string.

    RFC 2231-encoded parameters come back as a ``(charset, lang, value)``
    tuple; everything else is already a string.
    """
    if value is None:
        return None
    if isinstance(value, tuple):
        # ``(charset, lang, value)``: the value is percent-decoded bytes
        # carried in a latin-1 str, so it needs the charset applied. Doing
        # ``value[2]`` alone turns "documenté.pdf" into "documentÃ©.pdf".
        # A charset with no codec, or no character set, reads as UTF-8.
        if len(value) == 3 and value[0] and _text_codec(value[0]) is None:
            value = ("utf-8", value[1], value[2])
        try:
            value = collapse_rfc2231_value(value)
        except Exception:  # pylint: disable=broad-exception-caught
            value = value[-1]
    text = str(value).strip()
    return text or None


_EXTENDED_FILENAME_RE = re.compile(r"filename\*([0-9]+\*?)?")


def _extended_filename_first(content_disposition: str) -> bool:
    """True when an RFC 2231 ``filename*`` comes before any ``filename``."""
    # The stdlib's own splitter, so the order is that of ``get_params``.
    names = (
        param.partition("=")[0].strip().lower()
        for param in _parseparam(";" + content_disposition)
    )
    return next(
        (
            name != "filename"
            for name in names
            if name == "filename" or _EXTENDED_FILENAME_RE.fullmatch(name)
        ),
        False,
    )


def _preferred_filename(part: Message) -> str | None:
    """Return the first of ``filename`` and ``filename*``, as written.

    rspamd takes the first one, so the name we show is the one it checked:
    ``filename=fine.txt; filename*=utf-8''evil.exe`` is ``fine.txt`` for
    both, and so is the same with the order swapped and the names too.
    The mail RFCs say nothing of a part named twice; RFC 6266 §4.3 has
    HTTP clients prefer ``filename*``. Without either, or when the one
    taken is empty, ``Content-Type: name=`` is taken.

    The stdlib's ``get_params`` keeps plain parameters in order and puts
    the RFC 2231 ones, joined into one, after them: the first ``filename``
    entry is the first plain one, the last the extended one.

    A parameter the stdlib cannot read makes every parameter accessor of
    that header raise (an RFC 2231 section number past the int digit
    limit is one). The part then has no name; it is still kept, so an
    attachment cannot be hidden from the caller this way.
    """
    try:
        params = part.get_params(header="content-disposition") or []
        names = [value for key, value in params if key == "filename"]
        if names:
            disposition = str(part.get("content-disposition", ""))
            chosen = names[-1] if _extended_filename_first(disposition) else names[0]
            filename = _flatten_param(chosen)
            if filename:
                return filename
        return _flatten_param(part.get_param("name"))
    except Exception:  # pylint: disable=broad-exception-caught
        return None


# Headers whose value steers how the body is carved up or named. A
# control character in one of these is a structural risk, not a display
# quirk, which is why the check is scoped to them rather than every header.
_MIME_RELEVANT_HEADERS = frozenset(
    {
        "content-type",
        "content-disposition",
        "content-transfer-encoding",
        "content-id",
    }
)


def _iter_mime_header_values(part: Message):
    """Yield ``(name, raw_value)`` for the MIME-structural headers."""
    try:
        items = list(part.items())
    except Exception:  # pylint: disable=broad-exception-caught
        return
    for name, value in items:
        if str(name).lower() in _MIME_RELEVANT_HEADERS:
            yield str(name), str(value)


# Content types whose payload this parser reports as one opaque
# attachment and does not look inside. ``message/rfc822`` is deliberately
# absent: it fires on every forwarded message, so it would be noise
# rather than signal (the README says as much). These two are not
# ordinary mail —
#
#   message/partial       RFC 2046 §5.2.2 splits one message across
#                         several, so the payload only exists after a
#                         reassembly a per-message scanner never does.
#   message/external-body the content is fetched from elsewhere and is
#                         not in this message at all.
#
# — and both are long-standing ways to put something in front of a reader
# that no content scanner ever saw.
_OPAQUE_MESSAGE_DEFECTS = {
    "message/partial": "PartialMessageDefect",
    "message/external-body": "ExternalBodyDefect",
}


def _has_fold_inside_quotes(raw_value: str) -> bool:
    """True when a header folds *inside* a quoted parameter value.

    Folding between parameters is ordinary. Folding inside the quotes is
    where readers diverge: unfolding per RFC 5322 §2.2.3 removes the CRLF
    and keeps the WSP, so ``filename="pay<CRLF> load.exe"`` is
    ``pay load.exe`` here — but a parser that drops the whole fold reads
    ``payload.exe`` and one that truncates at the CR reads ``pay``. Three
    names for one attachment, which is the point of doing it.
    """
    in_quotes = False
    index = 0
    while index < len(raw_value):
        char = raw_value[index]
        if char == "\\" and in_quotes:
            index += 2
            continue
        if char == '"':
            in_quotes = not in_quotes
        elif in_quotes and char in "\r\n":
            return True
        index += 1
    return False


def _collect_message_ambiguity_defects(message: Message, defects: list[str]) -> None:
    """Root-level ambiguities: duplicated singleton headers, missing
    ``MIME-Version``.

    Kept separate from the per-part walk because these are properties of
    the message as a whole — a nested ``message/rfc822`` legitimately
    carries its own ``From``, and flagging that would be noise.
    """
    try:
        names = [str(k).lower() for k in message.keys()]
    except Exception:  # pylint: disable=broad-exception-caught
        return
    counts = Counter(names)

    # Called out separately from the rest: a second ``From`` is how a
    # sender shows one identity to the filter that authenticated the
    # message and another to the human who reads it (CERT VU#517845;
    # "Weak Links in Authentication Chains", USENIX 2020).
    if counts.get("from", 0) > 1:
        defects.append("DuplicateFromDefect")
    if any(counts.get(h, 0) > 1 for h in _RFC5322_SINGLETON_HEADERS):
        defects.append("DuplicateScalarHeaderDefect")

    # MIME syntax with no MIME-Version to license it. We parse it; a
    # strict receiver treats the body as flat text and never sees the
    # parts — including their attachments.
    if not counts.get("mime-version") and (
        message.is_multipart() or message.get("content-transfer-encoding")
    ):
        defects.append("MissingMimeVersionDefect")


def _media_key(value: str) -> tuple[Any, ...] | None:
    """A ``Content-Type`` value as compared with another: its type,
    subtype and parameters as rspamd reads them, the parameters of
    different names in any order. Readers take the first or the last of a
    repeated one, so its values keep their order. A charset is compared
    without case (RFC 2046 §4.1.2)."""
    media = multipart.media_type(_unfold(value))
    if media is None:
        return None
    params = sorted(
        (
            (param.name, param.value.lower())
            if param.name == "charset"
            else (param.name, param.value)
            for param in media.params
        ),
        key=lambda param: param[0],
    )
    return (media.type, media.subtype, tuple(params))


# Transfer encodings by name, lowercased: RFC 2045 §6.1 and the uuencode
# names rspamd decodes.
_TRANSFER_ENCODING_NAMES = frozenset(
    {
        "7bit",
        "8bit",
        "binary",
        "quoted-printable",
        "base64",
        "uuencode",
        "x-uuencode",
        "x-uue",
    }
)
# A "=" that is not before two hex digits or a line break (RFC 2045 §6.7).
_BAD_QP_RE = re.compile(rb"=(?![0-9A-Fa-f]{2}|\r?\n)")
# Base64 without its white space (RFC 2045 §6.8): groups of four, the last
# padded.
_BASE64_RE = re.compile(
    rb"(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?"
)


def _disposition_filenames(field) -> list:
    """The ``filename`` parameters of one Content-Disposition field, or none
    when the stdlib cannot read them (a damaged header, as for
    ``ct_params``)."""
    holder = Message()
    try:
        holder["Content-Disposition"] = str(field)
        params = holder.get_params(header="content-disposition") or []
    except Exception:  # pylint: disable=broad-exception-caught
        return []
    return [value for key, value in params if key == "filename"]


def _collect_ambiguity_defects(part: Message, defects: list[str]) -> None:
    """Record MIME constructs that different parsers resolve differently.

    None of these stop us producing output: we resolve each the way the
    reference parser does. But each is a point where a spam filter, a
    virus scanner and a mail client can disagree about what the message
    contains ("Email Smuggling with Differential Fuzzing of MIME Parsers",
    Andarzian, Meyers & Poll, 2025), so a consumer running a scanning or
    quarantine policy needs to see them.

    They are surfaced as ``_ext.defects`` entries alongside the stdlib
    ones: a signal, not a verdict.
    """
    try:
        content_types = part.get_all("content-type") or []
        encodings = part.get_all("content-transfer-encoding") or []
    except Exception:  # pylint: disable=broad-exception-caught
        # A sufficiently damaged header block can trip the stdlib's own
        # accessors; the absence of a defect flag must never be the thing
        # that aborts a parse.
        return

    # Duplicate structural headers: we take the ones rspamd takes
    # (``_choose_content_type``, ``multipart.transfer_encoding``). Clients
    # have been observed honouring the last, which changes the media type,
    # and with it whether the body is one blob of text or a multipart tree.
    if len(content_types) > 1:
        defects.append("DuplicateContentTypeDefect")
        if len({_media_key(str(v)) for v in content_types}) > 1:
            defects.append("ConflictingContentTypeDefect")
    if len(encodings) > 1:
        defects.append("DuplicateTransferEncodingDefect")
        if len({_unfold(str(v)).strip(" \t").lower() for v in encodings}) > 1:
            defects.append("ConflictingTransferEncodingDefect")

    # An encoding rspamd does not know (``multipart.transfer_encoding``). We
    # leave the body undecoded, as it does; lenient clients guess (base64
    # for "bas64", or quoted-printable whenever the data contains "="),
    # which reveals content the filter never saw decoded.
    transfer_encoding = cast(_Part, part).transfer_encoding
    if encodings and transfer_encoding is None:
        defects.append("UnrecognizedTransferEncodingDefect")
    # rspamd read the encoding from a value that is not its name (``base64;``,
    # ``base-64``, ``base64 (c)``): a reader that does not shows the body
    # undecoded.
    taken = next(
        (v for v in encodings if multipart.transfer_encoding([_unfold(v)])), None
    )
    if taken is not None and _unfold(taken).strip(" \t").lower() not in (
        _TRANSFER_ENCODING_NAMES
    ):
        defects.append("MalformedTransferEncodingDefect")
    if part.is_multipart():
        # RFC 2045 §6.4. rspamd passes base64 on to the parts without one,
        # other readers do not.
        if transfer_encoding not in (None, "7bit", "8bit"):
            defects.append("InvalidMultipartContentTransferEncodingDefect")
    else:
        # Damaged encoded data, which decoders read differently (RFC 2045
        # §6.7, §6.8): we decode it as rspamd does (``_decoded_part_body``).
        raw_body = cast(_Part, part).raw_body
        if transfer_encoding == "quoted-printable" and _BAD_QP_RE.search(raw_body):
            defects.append("InvalidQuotedPrintableDefect")
        if transfer_encoding == "base64" and not _BASE64_RE.fullmatch(
            raw_body.translate(None, b" \t\r\n")
        ):
            defects.append("InvalidBase64Defect")

    # RFC 2046 §5.1 says the preamble and epilogue are to be ignored, and
    # we ignore both. Mail clients have been observed rendering preamble
    # text as the message's first line, so it reaches the reader and
    # nothing downstream of this parser; the epilogue is the same gap at
    # the other end of the body.
    preamble = getattr(part, "preamble", None)
    if isinstance(preamble, str) and preamble.strip():
        defects.append("NonEmptyPreambleDefect")
    epilogue = getattr(part, "epilogue", None)
    if isinstance(epilogue, str) and epilogue.strip():
        defects.append("NonEmptyEpilogueDefect")

    # Two boundaries declared on one part: whichever we honour, the other
    # delimits parts we never see. (Inbox Invasion, CCS '24.)
    try:
        ct_params = part.get_params() or []
        cd_params = part.get_params(header="content-disposition") or []
    except Exception:  # pylint: disable=broad-exception-caught
        # A damaged header block can trip the stdlib accessors. Carry on
        # with no parameters rather than returning: the checks below read
        # other sources, and abandoning them would mean the most damaged
        # messages — the ones most worth flagging — get the fewest markers.
        ct_params, cd_params = [], []
    # Ours and the stdlib's: ``boundary=a boundary=b`` is two boundaries to
    # us and rspamd, one (``a boundary=b``) to the stdlib.
    media = cast(_Part, part).media
    for boundaries in (
        [_flatten_param(v) for k, v in ct_params if k == "boundary"],
        multipart.boundary_values(media) if media is not None else [],
    ):
        if len(boundaries) > 1:
            defects.append("DuplicateBoundaryParameterDefect")
            if len(set(boundaries)) > 1:
                defects.append("ConflictingBoundaryParameterDefect")
            break

    # A multipart whose boundary is absent or empty
    # (``NoBoundaryInMultipartDefect``) is recorded by ``_fill``: rspamd
    # splits it at its first ``--`` line, and so do we, where other parsers
    # show one flat part.

    # RFC 2047 encoded-words are not permitted in MIME parameters — RFC
    # 2231 is the mechanism for non-ASCII there. Senders use them anyway,
    # and receivers split: some decode, some show the raw ``=?…?=``. We
    # decode, so an attachment can carry one name past a scanner that
    # doesn't and a different one to the user.
    for _key, value in list(ct_params) + list(cd_params):
        flat = _flatten_param(value) or ""
        if "=?" in flat and "?=" in flat:
            defects.append("EncodedWordInParameterDefect")
            break

    # NUL and other control characters in a MIME-relevant header value.
    # Parsers disagree on all three available readings — strip them (as we
    # do), truncate at the first one, or keep them — so the same
    # ``report.pdf\x00.exe`` is three different filenames depending on who
    # is looking.
    for _name, raw_value in _iter_mime_header_values(part):
        if any(ord(c) < 0x20 and c not in "\t\r\n" or c == "\x7f" for c in raw_value):
            defects.append("ControlCharInHeaderDefect")
            break
    # NUL alone too: C parsers end the value there.
    if any("\x00" in value for _name, value in _iter_mime_header_values(part)):
        defects.append("NulInHeaderDefect")

    # A fold inside a quoted parameter value. Legal, and read three
    # different ways — see ``_has_fold_inside_quotes``.
    for _name, raw_value in _iter_mime_header_values(part):
        if _has_fold_inside_quotes(raw_value):
            defects.append("FoldInQuotedParameterDefect")
            break

    # A part we hand over without looking inside.
    opaque = _OPAQUE_MESSAGE_DEFECTS.get(_part_type(part))
    if opaque:
        defects.append(opaque)

    # The part names itself twice and differently. A recipient picking
    # ``Content-Type: name=`` — or honouring RFC 6266 §4.3's preference
    # for ``filename*`` — saves the file under a name the other never
    # saw, which is the whole point of a double extension. Every name is
    # compared decoded, as we serve it (``_get_part_info``): Thunderbird
    # sends ``name="=?UTF-8?…?="`` with the same name in ``filename*``.
    raw_names = [v for k, v in ct_params if k == "name"]
    if media is not None:
        raw_names += [param.value for param in media.params if param.name == "name"]
    for field in part.get_all("content-disposition") or []:
        raw_names += _disposition_filenames(field)
    names = {
        decode_rfc2047_header(flat)
        for flat in (_flatten_param(v) for v in raw_names)
        if flat
    }
    names.discard("")
    if len(names) > 1:
        defects.append("ConflictingAttachmentNameDefect")
        # RFC 6266 §4.3 has an ASCII ``filename`` stand in for ``filename*``
        # with the same extension. With another one, rspamd checks the
        # extension of ``filename`` while we serve the file as ``filename*``.
        extensions = {
            os.path.splitext(sanitize_filename(name) or "")[1].lower() for name in names
        }
        if len(extensions) > 1:
            defects.append("ConflictingAttachmentExtensionDefect")


# RFC 2045 §5.1 ``token``, lowercased: printable ASCII but space and tspecials.
_MIME_TOKEN_RE = re.compile(r"[!#$%&'*+\-.^_`|~0-9a-z]+")


# The types rspamd gives a ``Content-Type`` without a subtype.
_TYPES_WITHOUT_SUBTYPE = {
    "text": "text/plain",
    "html": "text/html",
    "application": "application/octet-stream",
}


def _part_type(part: Message) -> str:
    """The ``type/subtype`` of a part as rspamd reads it, lowercased.

    A part without a ``Content-Type`` that reads has its default type
    (RFC 2045 §5.2, RFC 2046 §5.1.5). A type that is not two tokens gives
    ``application/octet-stream``, as rspamd gives it for ``application``
    (``text`` is ``text/plain``, ``html`` ``text/html``): kept as it was,
    its control characters reached the ``Content-Type`` of the download. A
    multipart part is ``multipart/mixed`` without a subtype that is a token
    (RFC 2046 §5.1.3).
    """
    media = cast(_Part, part).media
    if media is None:
        return part.get_default_type()
    if media.type == "multipart":
        subtype = media.subtype if _MIME_TOKEN_RE.fullmatch(media.subtype) else "mixed"
        return f"multipart/{subtype}"
    if not media.subtype and media.type in _TYPES_WITHOUT_SUBTYPE:
        return _TYPES_WITHOUT_SUBTYPE[media.type]
    if _MIME_TOKEN_RE.fullmatch(media.type) and _MIME_TOKEN_RE.fullmatch(media.subtype):
        return f"{media.type}/{media.subtype}"
    return "application/octet-stream"


def _is_inline_media_type(content_type: str) -> bool:
    """
    Check if the content type is an inline media type (image/*, audio/*, video/*).

    Args:
        content_type: MIME type string (e.g., "image/png", "audio/mp3")

    Returns:
        True if the type is an inline media type
    """
    return (
        content_type.startswith("image/")
        or content_type.startswith("audio/")
        or content_type.startswith("video/")
    )


def _decoded_part_body(part: Message) -> bytes:
    """The body of the leaf part ``part``, decoded as rspamd decodes it.

    A body with no encoding rspamd knows, or uuencode it cannot decode, is
    kept as it is. The stdlib decoders differ on damaged input, and the
    reader would be shown text the filter did not scan: ``via=\\rJUNK\\ngra``
    as ``viagra`` where rspamd scans ``viaJUNK\\ngra``, a base64 body it
    could not decode as it was, readable text included, or uuencode rspamd
    gives up on decoded.
    """
    raw = cast(_Part, part).raw_body
    encoding = cast(_Part, part).transfer_encoding
    if encoding == "base64":
        return multipart.decode_base64(raw)
    if encoding == "quoted-printable":
        return multipart.decode_quoted_printable(raw)
    if encoding == "uuencode":
        decoded = multipart.decode_uuencode(raw)
        return raw if decoded is None else decoded
    return raw


def _get_part_info(part: Message) -> dict[str, Any]:
    """
    Extract relevant information from a MIME part for classification.

    Args:
        part: A stdlib ``email.message.Message`` part

    Returns:
        Dictionary with type, disposition, name, body, content_id, part_id
    """
    part_type = _part_type(part)

    # ``get_content_disposition`` returns the lowercased main token
    # ("attachment" / "inline" / None) per RFC 6266 — exactly what the
    # classifier downstream wants.
    disposition = part.get_content_disposition()

    # RFC 2231 is undone by ``_preferred_filename``; RFC 2047 encoded-words,
    # which senders put in parameters anyway, are decoded here.
    filename: str | None = None
    raw_filename = _preferred_filename(part)
    if raw_filename:
        filename = decode_rfc2047_header(raw_filename)

    # Content-ID per RFC 8621 §4.1.4: "CFWS and surrounding angle
    # brackets are removed". ``.strip("<>")`` alone would (a) strip
    # ALL leading/trailing < / > rather than a single outer pair and
    # (b) ignore inline ``(comment)`` blocks. Use the shared CFWS
    # helper, then peel a single outer angle-bracket pair.
    content_id_header = part.get("Content-ID")
    content_id: str | None = None
    if content_id_header:
        cleaned = _strip_cfws(str(content_id_header))
        if cleaned.startswith("<") and cleaned.endswith(">") and len(cleaned) >= 2:
            cleaned = cleaned[1:-1].strip()
        content_id = cleaned or None

    # Body bytes (or None for multipart parts / unrecoverable).
    body = None if part.is_multipart() else _decoded_part_body(part)

    # Declared charset for text/* parts. Guarded — ``get_content_charset``
    # parses RFC 2231 params and can raise on malformed input under
    # compat32. None means "no charset declared" (RFC 2045 §5.2 defaults
    # to us-ascii, but we treat None as "fall back to UTF-8 with replace"
    # which round-trips ASCII cleanly and is a safer default for the
    # garden-variety untagged-UTF-8 senders we see in practice).
    try:
        charset = part.get_content_charset()
    except (LookupError, ValueError, UnicodeDecodeError, AttributeError):
        charset = None

    # Per-part Content-Language (RFC 3282) — comma-separated tag list.
    # Per RFC 8621 §4.1.4 the JMAP shape is ``String[] | null``.
    language_header = part.get("Content-Language")
    language: list[str] | None = None
    if language_header:
        language = [
            tag.strip() for tag in str(language_header).split(",") if tag.strip()
        ] or None

    # Per-part Content-Location (RFC 2557). String | null per spec.
    location_header = part.get("Content-Location")
    location = str(location_header).strip() if location_header else None
    if not location:
        location = None

    # Per-part header list — JMAP EmailHeader[] in document order with
    # Raw form values (NOT RFC 2047-decoded), mirroring the top-level
    # ``headers`` projection in §4.1.2.
    part_headers: list[dict[str, str]] = []
    for k, v in part.raw_items():
        # Mirror the top-level headers pipeline: repair stdlib's
        # surrogate-escape mangling of 8-bit bytes, then strip NULs
        # (PostgreSQL TEXT can't carry \x00; downstream stores fail
        # asymmetrically if part headers do and message headers
        # don't).
        part_headers.append(
            {
                "name": k,
                "value": _strip_nul_bytes(_repair_surrogate_escaped(str(v))),
            }
        )

    return {
        "type": part_type,
        "disposition": disposition,
        "name": filename,
        "body": body,
        "charset": charset,
        "content_id": content_id,
        "language": language,
        "location": location,
        "part_headers": part_headers,
        "part_id": "",
    }


def _build_body_part_dict(part_info: dict[str, Any]) -> tuple[EmailBodyPart, bool]:
    """Build a JMAP ``EmailBodyPart`` for textBody/htmlBody arrays.

    Returns ``(part, encoding_problem)``. ``encoding_problem`` is True
    when the text decode hit a missing-charset / wrong-charset fallback;
    callers route it into ``bodyValues[partId].isEncodingProblem``.

    Per RFC 8621 §4.1.4: ``partId``, ``size``, ``name``, ``type``,
    ``charset``, ``disposition``, ``cid`` are first-class fields. We
    additionally inline ``content`` (the decoded body) for ergonomic
    direct access; the ``body_values=True`` opt-in strips it back out.
    """
    body = part_info["body"]
    part_type = part_info["type"]

    encoding_problem = False
    # Binary types (images, audio, video): base64-encode for JSON transport.
    if _is_inline_media_type(part_type):
        content = base64.b64encode(body).decode("ascii")
        size = len(body)
    # Text types — decode using the part's declared charset (RFC 2045)
    # so Windows-1252, ISO-8859-*, GB2312 etc. survive intact. Falls
    # back to UTF-8 with replacement on missing/unknown charsets so
    # untagged 8-bit input still produces a printable string.
    else:
        codec = _text_codec(part_info.get("charset") or "utf-8")
        try:
            if codec is None:
                raise LookupError
            content = body.decode(codec, errors="replace")
        except (LookupError, ValueError):
            # See ``decode_rfc2047_header`` for why the catch is this wide:
            # the charset comes off the wire, and a decode call can be
            # rejected for reasons that are not ``UnicodeDecodeError``.
            content = body.decode("utf-8", errors="replace")
            encoding_problem = True
        size = len(body)

    part = EmailBodyPart(
        partId=part_info["part_id"],
        # ``blobId`` is server-set in real JMAP (identifies a blob in the
        # store). The library has no blob store; we emit ``None`` so the
        # field shape matches the spec and the caller can assign one
        # before sending the object to a JMAP server.
        blobId=None,
        type=part_type,
        size=size,
        name=part_info["name"] or None,
        charset=part_info.get("charset") or None,
        disposition=part_info["disposition"] or None,
        cid=part_info["content_id"],
        language=part_info.get("language"),
        location=part_info.get("location"),
        headers=part_info.get("part_headers") or [],
        # Leaf parts have no children.
        subParts=None,
        content=_strip_nul_bytes(content),
    )
    return part, encoding_problem


def _build_attachment_from_part_info(
    part_info: dict[str, Any], disposition_override: str = "attachment"
) -> EmailBodyPart:
    """Build a JMAP ``EmailBodyPart`` for the attachments array."""
    disposition = part_info["disposition"] or disposition_override
    # JMAP spec: ``name`` is ``String | null``. We don't substitute
    # ``"unnamed"`` here — if a downstream consumer wants a default,
    # they can synthesize one. ``sanitize_filename`` returns ``None``
    # for a missing name and for one that sanitizes away to nothing,
    # which is exactly the field's shape.
    body_bytes = part_info["body"] or b""
    return {
        "partId": part_info["part_id"],
        "blobId": None,
        "type": part_info["type"],
        "size": len(body_bytes),
        "name": sanitize_filename(part_info["name"]),
        "charset": part_info.get("charset") or None,
        "disposition": disposition,
        "cid": part_info["content_id"],
        "language": part_info.get("language"),
        "location": part_info.get("location"),
        "headers": part_info.get("part_headers") or [],
        "subParts": None,
        # Project extensions: inline bytes + sha256 so callers without a
        # blob store can still index / re-emit the part. See the
        # ``EmailBodyPart`` docstring in :mod:`jmap_email.types`.
        "content": body_bytes,
        "sha256": hashlib.sha256(body_bytes).hexdigest(),
    }


def _build_body_structure(
    message: Message, options: ParseOptions
) -> EmailBodyPart | None:
    """Recursively build a JMAP ``bodyStructure`` tree.

    Per RFC 8621 §4.1.4, ``bodyStructure`` is the entire ``EmailBodyPart``
    tree rooted at the top-level part. Each multipart container exposes
    its children as ``subParts``; leaf parts carry the same fields as
    ``textBody`` / ``attachments`` entries (without ``content`` here —
    content lives in ``bodyValues`` when requested).

    Returns ``None`` on walk error.
    """
    try:
        return _build_body_structure_node(
            message, ["1"], counter={"parts": 0}, options=options
        )
    except (RecursionError, ValueError, TypeError, AttributeError):
        return None


def _build_body_structure_node(
    part: Message,
    path: list[str],
    *,
    options: ParseOptions,
    counter: dict[str, int],
    depth: int = 0,
) -> EmailBodyPart:
    """Build a single node of the bodyStructure tree.

    Enforces the same depth + part-count caps as the default body walk
    (``_parse_body_structure``). A flat multipart with a million sub-
    parts under one container would otherwise bypass
    ``options.max_mime_parts`` when the caller opted into
    ``body_structure=True``.

    Per RFC 8621 §4.1.4: ``partId`` (and ``blobId``) MUST be ``null``
    if and only if the part is ``multipart/*``.
    """
    counter.setdefault("next_part_id", 0)
    is_multipart = part.is_multipart()

    # Leaf partIds must match the flat counter assigned by
    # ``_parse_body_structure`` so ``bodyStructure["partId"]`` can be
    # used as a lookup key into ``bodyValues`` and against the entries
    # in ``textBody`` / ``htmlBody`` / ``attachments`` (RFC 8621 §4.1.4).
    # The hierarchical ``path`` is kept only for the truncation walk's
    # diagnostic value — it is not exposed.
    if not is_multipart:
        counter["next_part_id"] += 1
        leaf_part_id: str | None = str(counter["next_part_id"])
    else:
        leaf_part_id = None

    # A multipart at the deepest level allowed is split (``_fill``): its
    # parts, one level below, are kept.
    if (
        depth > options.max_mime_nesting_depth + 1
        or counter["parts"] >= options.max_mime_parts
    ):
        # Truncated stub: still spec-shaped (null partId/blobId for
        # multipart) so consumers don't have to special-case it.
        return {
            "partId": leaf_part_id,
            "blobId": None,
            "type": _part_type(part),
            "size": 0,
            "name": None,
            "charset": None,
            "disposition": None,
            "cid": None,
            "language": None,
            "location": None,
            "headers": [],
            "subParts": [] if is_multipart else None,
        }
    counter["parts"] += 1

    info = _get_part_info(part)
    info["part_id"] = leaf_part_id or ""
    node: EmailBodyPart = EmailBodyPart(
        # multipart/* parts: partId and blobId are null per RFC 8621 §4.1.4
        # "if and only if". Leaf parts get a stable flat id matching
        # the one assigned in ``textBody`` / ``htmlBody`` / ``attachments``.
        partId=leaf_part_id,
        blobId=None,
        type=info["type"],
        size=0 if is_multipart else len(info["body"] or b""),
        name=info["name"] or None,
        charset=info["charset"] or None,
        disposition=info["disposition"] or None,
        cid=info["content_id"],
        language=info.get("language"),
        location=info.get("location"),
        headers=info.get("part_headers") or [],
        subParts=None,
    )
    if is_multipart:
        # Truncate the subParts list at the part-count cap. The deep-cap
        # check at function entry catches one runaway level; this loop-
        # level cap stops a single flat multipart with a million siblings
        # from emitting a million stub nodes (each stub costs memory
        # even if not recursed into).
        children = _subparts(part)
        sub_nodes: list[EmailBodyPart] = []
        for i, child in enumerate(children):
            if counter["parts"] >= options.max_mime_parts:
                logger.warning(
                    "MIME part count exceeds limit %d; truncating bodyStructure",
                    options.max_mime_parts,
                )
                break
            sub_nodes.append(
                _build_body_structure_node(
                    child,
                    path + [str(i + 1)],
                    depth=depth + 1,
                    counter=counter,
                    options=options,
                )
            )
        node["subParts"] = sub_nodes
    return node


def _subparts(part: Message) -> list[Message]:
    """Return the parts of the multipart part ``part`` (see ``_fill``)."""
    return cast(list[Message], part.get_payload())


def _parse_body_structure(
    parts: list[Message],
    multipart_type: str,
    in_alternative: bool,
    html_body: list[EmailBodyPart] | None,
    text_body: list[EmailBodyPart] | None,
    attachments: list[EmailBodyPart],
    *,
    options: ParseOptions,
    counter: dict[str, Any],
    depth: int = 0,
    parent_boundaries: tuple[bytes, ...] = (),
) -> None:
    """
    Recursively parse MIME structure following JMAP spec algorithm (Section 4.1).

    This implements the parseStructure algorithm from the JMAP specification,
    with a modification: inline media types are NOT added to attachments when
    one of textBody/htmlBody is null (unlike the spec example).

    Args:
        parts: List of MIME parts to process
        multipart_type: Type of parent multipart (mixed/alternative/related)
        in_alternative: Whether we're inside a multipart/alternative
        html_body: List to append HTML body parts (or None if nullified)
        text_body: List to append text body parts (or None if nullified)
        attachments: List to append attachment parts
        depth: Current recursion depth (guards against MIME bombs that
            would otherwise blow Python's recursion limit).
        counter: Shared mutable counter dict tracking total visited
            parts across the whole walk. Caps prevent
            ``multipartmaxparts``-style DoS at low depth (e.g. 1000
            flat parts that wouldn't trip the depth guard).
        parent_boundaries: MIME boundaries of every multipart ancestor on
            the current path. If a child multipart re-declares one of
            these boundaries we refuse to recurse — the inner delimiters
            collide with an ancestor's, so the inner tree is ambiguous
            and parsers will disagree on what content it holds (the
            Mailsploit / body-smuggling class). Dropping the inner tree
            is safer than surfacing parts that other receivers might
            interpret differently.
    """
    counter.setdefault("next_part_id", 0)

    # Hard depth cap to defeat MIME-bomb style inputs (deeply nested
    # multiparts crafted to exhaust CPython's recursion limit). Below
    # the cap, real-world legitimate messages are unaffected. A multipart
    # at the deepest level allowed is split (``_fill``): its parts, one
    # level below, are kept.
    if depth > options.max_mime_nesting_depth + 1:
        logger.warning(
            "MIME nesting depth %d exceeds limit %d; truncating walk",
            depth,
            options.max_mime_nesting_depth,
        )
        return

    # Track lengths for multipart/alternative fallback
    text_length = len(text_body) if text_body is not None else -1
    html_length = len(html_body) if html_body is not None else -1

    for i, part in enumerate(parts):
        if counter["parts"] >= options.max_mime_parts:
            logger.warning(
                "MIME part count exceeds limit %d; truncating walk",
                options.max_mime_parts,
            )
            return
        counter["parts"] += 1
        part_type = _part_type(part)
        # A message/rfc822 part is a leaf: surfaced as one attachment, not
        # exploded into its inner parts (see ``_fill``).
        is_multipart = part.is_multipart()

        # Get part info for classification, assigning a stable partId.
        part_info = _get_part_info(part)
        # Multipart containers don't get a partId in our flattened
        # output (they have no body content). Leaf parts get a stable
        # incrementing ID.
        if not is_multipart:
            counter["next_part_id"] += 1
            part_info["part_id"] = str(counter["next_part_id"])

        # Determine if this is an inline body part (not attachment)
        # Per JMAP spec: disposition != "attachment" AND
        # (type is text/plain OR text/html OR inline media) AND
        # (first part OR (not in related AND (is inline media OR no filename)))
        is_inline = (
            part_info["disposition"] != "attachment"
            and (
                part_type in {"text/plain", "text/html"}
                or _is_inline_media_type(part_type)
            )
            and (
                i == 0
                or (
                    multipart_type != "related"
                    and (_is_inline_media_type(part_type) or not part_info["name"])
                )
            )
        )

        if is_multipart:
            # Boundary-reuse defence (RFC 2046 §5.1.1: a boundary value
            # must not appear inside an encapsulated part). When an
            # inner multipart re-declares a boundary that an ancestor
            # already uses, the inner delimiters are ambiguous — strict
            # and lenient parsers will split the tree differently, so
            # an attacker can hide content that some receivers surface
            # and others don't. Refuse the recursion and drop the
            # opaque subtree. Compared as the delimiter lines were.
            sub_boundary = cast(_Part, part).boundary_key
            if sub_boundary and sub_boundary in parent_boundaries:
                logger.warning(
                    "MIME boundary %r reused at depth %d; "
                    "marking structure ambiguous (body-smuggling defence)",
                    sub_boundary,
                    depth + 1,
                )
                # Once any ancestor's boundary is re-declared, stdlib's
                # split of the rest of the tree is no longer well-defined
                # — sibling text/plain parts at the outer level may
                # actually belong to the inner subtree depending on
                # which parser you ask. We flag the whole walk so the
                # top-level caller clears all collected bodies; safer
                # than letting some receivers process content others
                # would hide.
                counter["ambiguous_structure"] = 1
                continue

            # Recurse into multipart
            # Read like the part's type, so a folded "multipart/\r\n
            # alternative" is routed as the alternative it is.
            sub_multipart_type = _part_type(part).partition("/")[2]
            sub_parts = _subparts(part)
            sub_parents = (
                (*parent_boundaries, sub_boundary)
                if sub_boundary
                else parent_boundaries
            )
            _parse_body_structure(
                sub_parts,
                sub_multipart_type,
                in_alternative or sub_multipart_type == "alternative",
                html_body,
                text_body,
                attachments,
                depth=depth + 1,
                counter=counter,
                options=options,
                parent_boundaries=sub_parents,
            )

        elif is_inline:
            # Handle inline parts based on context
            encoding_problems = counter.setdefault("encoding_problems", {})
            if multipart_type == "alternative":
                # In direct alternative: route based on type only
                if part_type == "text/plain":
                    if text_body is not None:
                        body_part, ep = _build_body_part_dict(part_info)
                        text_body.append(body_part)
                        if ep:
                            encoding_problems[part_info["part_id"]] = True
                elif part_type == "text/html":
                    if html_body is not None:
                        body_part, ep = _build_body_part_dict(part_info)
                        html_body.append(body_part)
                        if ep:
                            encoding_problems[part_info["part_id"]] = True
                else:
                    # Other types in alternative go to attachments
                    attachments.append(_build_attachment_from_part_info(part_info))
                continue

            # Outside alternative but within an alternative ancestor
            if in_alternative:
                # text/plain nullifies htmlBody locally
                if part_type == "text/plain":
                    html_body = None
                # text/html nullifies textBody locally
                if part_type == "text/html":
                    text_body = None

            # Push to both arrays if not nullified
            if text_body is not None or html_body is not None:
                body_part, ep = _build_body_part_dict(part_info)
                if ep:
                    encoding_problems[part_info["part_id"]] = True
                if text_body is not None:
                    text_body.append(body_part)
                if html_body is not None:
                    html_body.append(body_part)

            # NOTE: We intentionally skip the JMAP spec's condition:
            # if ((!textBody || !htmlBody) && isInlineMediaType) attachments.push(part)
            # This is our modification to not duplicate inline media in attachments

        else:
            # Non-inline parts go to attachments
            attachments.append(_build_attachment_from_part_info(part_info))

    # Handle multipart/alternative fallback:
    # If only one type was found, copy to the other array
    if (
        multipart_type == "alternative"
        and text_body is not None
        and html_body is not None
    ):
        # Found HTML part only - copy to textBody
        if text_length == len(text_body) and html_length != len(html_body):
            for j in range(html_length, len(html_body)):
                text_body.append(html_body[j])
        # Found text part only - copy to htmlBody
        if html_length == len(html_body) and text_length != len(text_body):
            for j in range(text_length, len(text_body)):
                html_body.append(text_body[j])


def _parse_message_content(
    message: Message,
    *,
    options: ParseOptions = DEFAULT_PARSE_OPTIONS,
    defects: list[str] | None = None,
) -> dict[str, Any]:
    """Extract textBody / htmlBody / attachments from a message, JMAP-shaped.

    Uses the JMAP spec's parseStructure algorithm (RFC 8621 §4.1.4) to
    handle multipart structures (alternative / related / mixed). Inline
    media types (image/* etc.) stay in textBody/htmlBody rather than
    being demoted to attachments. ``Content-Disposition: attachment``
    forces the attachments array.

    Failures in the recursive walk are recorded in ``defects`` (when
    provided) so consumers see a programmatic signal beyond a log line.
    """
    result: dict[str, Any] = {"textBody": [], "htmlBody": [], "attachments": []}
    if defects is None:
        defects = []

    counter: dict[str, Any] = {"parts": 0, "next_part_id": 0}
    try:
        # Use the JMAP-style recursive parser
        # Wrap the message in a list and treat it as if inside multipart/mixed
        _parse_body_structure(
            [message],
            "mixed",
            False,
            result["htmlBody"],
            result["textBody"],
            result["attachments"],
            options=options,
            counter=counter,
        )
    except Exception as e:  # pylint: disable=broad-exception-caught
        logger.error("Error parsing message body structure: %s", e, exc_info=True)
        defects.append("BodyStructureWalkError")

    # Boundary-reuse defence (Mailsploit class): once any inner multipart
    # re-declares an ancestor's boundary, stdlib's split of the rest of
    # the tree is ambiguous — sibling parts at outer levels may actually
    # belong to the hidden inner subtree. We clear everything so strict
    # and lenient receivers agree on what the message carries (nothing).
    if counter.get("ambiguous_structure"):
        defects.append("BoundaryReuseAmbiguousStructure")
        return {
            "textBody": [],
            "htmlBody": [],
            "attachments": [],
            "encoding_problems": {},
        }

    result["encoding_problems"] = counter.get("encoding_problems") or {}
    return result


# ────────────────────────────────────────────────────────────────────
# JMAP shape helpers (RFC 8621 §4.1.2 — typed header projections)
# ────────────────────────────────────────────────────────────────────


def _jmap_addresses(pairs: list[tuple[str, str]]) -> list[EmailAddress] | None:
    """Convert a list of ``(name, addr)`` tuples to JMAP ``EmailAddress[]``.

    Per RFC 8621 §4.1.2.3, ``EmailAddress = {name: String|null, email: String}``.
    Returns ``None`` when ``pairs`` is empty so callers can distinguish
    "no header" from "header present but empty".
    """
    if not pairs:
        return None
    return [{"name": name or None, "email": addr} for name, addr in pairs]


# RFC 5322 §2.1.1 caps a line at 998 characters and a msg-id cannot be
# folded, so no conforming writer sends a longer one.
_MAX_MSG_ID_CHARS = 998


def _jmap_message_ids(raw_header_value: str) -> list[str] | None:
    """Split a Message-ID / In-Reply-To / References header into ``String[]``.

    Per RFC 8621 §4.1.2.1, ``MessageIds = String[]`` where each string is
    the msg-id with surrounding ``<>`` AND surrounding CFWS removed.
    Comments may appear between ids (``<id1@x> (forwarded) <id2@x>``),
    so we strip CFWS via :func:`_strip_cfws` before splitting on
    whitespace. An id longer than ``_MAX_MSG_ID_CHARS`` is dropped.

    Returns ``None`` when the header value is empty / absent.
    """
    if not raw_header_value:
        return None
    cleaned = _strip_cfws(raw_header_value)
    ids: list[str] = []
    for token in cleaned.split():
        stripped = token.strip()
        if stripped.startswith("<") and stripped.endswith(">") and len(stripped) >= 2:
            stripped = stripped[1:-1]
        if stripped and len(stripped) <= _MAX_MSG_ID_CHARS:
            ids.append(stripped)
    return ids or None


def _jmap_iso_date(dt: datetime | None) -> str | None:
    """Format a datetime as RFC 8621 ``Date`` (ISO-8601 with offset).

    JMAP's ``Date`` keeps the original UTC offset (unlike ``UTCDate``
    which always normalizes to ``Z``). A naive datetime is treated as
    UTC. Returns ``None`` when ``dt`` is ``None`` so a missing Date
    header surfaces as ``null``.
    """
    if dt is None:
        return None
    if dt.tzinfo is None or dt.tzinfo.utcoffset(dt) is None:
        dt = dt.replace(tzinfo=dt_timezone.utc)
    # ``datetime.isoformat`` emits ``+HH:MM`` for fixed offsets and
    # ``+00:00`` for UTC — matching JMAP's ``Date`` exactly.
    return dt.isoformat()


def _nfc(text: str) -> str:
    """NFC-normalize text per RFC 8621 §4.1.2.4 ``Text`` form."""
    return unicodedata.normalize("NFC", text)


def _jmap_subject(raw_value: str | None) -> str | None:
    """Return the JMAP ``subject`` field: one line of NFC-normalized text,
    with no control or bidi control character (see ``_one_line`` and
    ``_SUBJECT_STRIPPED_TABLE``). ``None`` when the Subject header was
    absent (preserves the spec's null-vs-empty distinction)."""
    if raw_value is None:
        return None
    return _nfc(_one_line(raw_value).translate(_SUBJECT_STRIPPED_TABLE))


def _jmap_headers(raw_headers: list[tuple[str, str, str]]) -> list[dict[str, str]]:
    """Build the JMAP ``headers`` field: ``EmailHeader[]`` in document order.

    Per RFC 8621 §4.1.1 + §4.1.2 Raw form: ``EmailHeader = {name: String,
    value: String}`` where ``name`` preserves the wire case and ``value``
    is the **raw** header octets — surrogate-repaired, but NOT RFC 2047-
    decoded, NOT internal-whitespace-collapsed beyond the unfolding the
    spec mandates (CRLF+WSP → SP). Consumers needing decoded text
    should use the typed projections (``subject``, ``from``, etc.) or
    pass each ``value`` through :func:`decode_rfc2047_header` themselves.

    ``raw_headers`` is a list of ``(wire_name, decoded_value, raw_value)``
    tuples; we emit the raw_value slot for spec conformance and
    DKIM-canonicalisation / forensic-replay use cases.
    """
    return [
        {"name": wire_name, "value": raw_value}
        for wire_name, _, raw_value in raw_headers
    ]


def _compute_has_attachment(attachments: list[EmailBodyPart]) -> bool:
    """Compute the JMAP ``hasAttachment`` field.

    Per RFC 8621 §4.1.4: "A server SHOULD set ``hasAttachment`` to
    true if the attachments list contains at least one item that does
    not have ``Content-Disposition: inline``." The check is therefore
    "any disposition that isn't literally ``inline``" — covers items
    with ``attachment`` *and* any non-standard disposition value
    (``form-data``, etc.) that a real-world sender might emit.
    """
    return any(att.get("disposition") != "inline" for att in attachments)


def _inline_text_content(part: EmailBodyPart) -> str:
    """Return a part's inline ``content`` narrowed to ``str``.

    ``EmailBodyPart.content`` is typed ``str | bytes`` because some
    parts (e.g. inline images riding in ``textBody`` / ``htmlBody`` for
    rendering) may carry raw bytes, while ``text/*`` parts always carry
    ``str``. That conditional invariant cannot be expressed in the
    TypedDict, so this accessor narrows the union at a single boundary:
    ``bytes`` (or absence) yields ``""`` rather than leaking a
    ``b'...'`` repr downstream.

    Note: inline media in ``textBody`` / ``htmlBody`` carries base64
    ``str`` content, so this narrowing does not exclude it — callers
    that want prose only must additionally filter on the part ``type``
    (see :func:`_first_textual_content`).
    """
    content = part.get("content")
    return content if isinstance(content, str) else ""


def _first_textual_content(parts: list[EmailBodyPart]) -> tuple[str, str]:
    """Return ``(content, type)`` of the first ``text/*`` part, skipping
    inline media.

    ``textBody`` / ``htmlBody`` interleave inline media (e.g. a leading
    logo) whose ``content`` is a base64 ``str``, not prose. Feeding that
    to the preview would emit unreadable base64 and pay the cleaning cost
    over a large blob, so inline-media parts are skipped in favour of the
    first part that actually carries text.

    The part's own ``type`` is returned alongside its content because the
    preview cleaner keys off it: the ``htmlBody`` list is not *guaranteed*
    to hold ``text/html`` (a sender can put a ``text/plain`` alternative
    there), so inferring the type from which list we drew is a guess where
    the part itself carries the answer.
    """
    for part in parts:
        part_type = part.get("type", "")
        if not _is_inline_media_type(part_type):
            content = _inline_text_content(part)
            if content:
                return content, part_type
    return "", ""


def _compute_preview(
    text_body: list[EmailBodyPart],
    html_body: list[EmailBodyPart],
    max_chars: int,
    max_scan_bytes: int,
) -> str:
    """Compute the JMAP ``preview`` field: a single-line excerpt drawn
    from the HTML body, falling back to the plain-text body, truncated to
    ``max_chars``.

    HTML is preferred because that is the part mail clients render, so
    the preview reflects what the user will actually see. Deriving it
    from ``text/plain`` instead would let a ``multipart/alternative``
    whose text and HTML parts disagree (a known preview-spoofing trick)
    show a preview that mismatches the rendered body.

    The fallback triggers on an empty *preview*, not just an absent HTML
    part: a link-/image-only HTML body yields no visible text, and the
    text/plain alternative usually carries the real message — so we use it
    rather than ship a blank preview.

    Per RFC 8621 §4.1.4, ``preview`` is server-set, single-line, and
    ``MUST NOT`` exceed 256 characters; ``max_chars`` (sourced from
    :attr:`ParseOptions.max_preview_chars`, default 256) is that cap.
    The heavy lifting (HTML + markdown strip, then truncate) is done
    by :func:`jmap_email.preview_text` — cleaning happens before
    truncation so leading syntax never consumes the preview budget.

    Each source is cleaned according to its own part ``type``: the
    text/plain conventions (``>``-quoted lines, markdown syntax) would
    delete literal content from an HTML part, so ``preview_text`` is told
    which wire format it was handed.
    """
    html_src, html_type = _first_textual_content(html_body)
    preview = (
        preview_text(
            html_src,
            max_chars=max_chars,
            max_scan_bytes=max_scan_bytes,
            content_type=html_type,
        )
        if html_src
        else ""
    )
    if not preview:
        text_src, text_type = _first_textual_content(text_body)
        if text_src:
            preview = preview_text(
                text_src,
                max_chars=max_chars,
                max_scan_bytes=max_scan_bytes,
                content_type=text_type,
            )
    return preview


def _build_body_values(
    text_body: list[EmailBodyPart],
    html_body: list[EmailBodyPart],
    encoding_problems: dict[str, bool],
) -> dict[str, dict[str, Any]]:
    """Build the JMAP ``bodyValues`` map: ``{partId: EmailBodyValue}``.

    Per RFC 8621 §4.1.4, ``bodyValues`` is a map for ``text/*`` parts
    only — non-text parts (inline images, audio, video) that ride in
    ``textBody`` / ``htmlBody`` for rendering purposes are excluded.

    Per §4.1.4 ``EmailBodyValue.value``: line endings are normalised
    to ``\\n`` (CR / CRLF / LF all collapse to LF).

    ``isTruncated`` is always ``false`` — we never truncate.
    ``isEncodingProblem`` flips when the part's charset was missing or
    unknown and the body decoder fell back to utf-8/replace; the
    producer records that signal in ``encoding_problems`` keyed by
    ``partId``.
    """
    values: dict[str, dict[str, Any]] = {}
    for part in (*text_body, *html_body):
        part_id = part.get("partId")
        # Spec restricts the map to ``text/*`` parts. An inline image
        # in textBody has type=image/png and its ``content`` is base64
        # — emitting it as a string value here would be a category
        # error for clients reading ``bodyValues``. Leaf parts always
        # have a partId; the check narrows the type.
        if not part_id or not (part.get("type") or "").lower().startswith("text/"):
            continue
        raw = _inline_text_content(part)
        # Per spec §4.1.4: "CRLF, LF, and CR should be normalized to LF."
        normalised = raw.replace("\r\n", "\n").replace("\r", "\n")
        values.setdefault(
            part_id,
            {
                "value": normalised,
                "isEncodingProblem": encoding_problems.get(part_id, False),
                "isTruncated": False,
            },
        )
    return values


def _strip_body_part_content(
    body_parts: list[EmailBodyPart],
) -> list[EmailBodyPart]:
    """Remove ``content`` from each body part — used when ``body_values``
    is enabled so the content lives in the ``bodyValues`` map only."""
    return [
        cast(EmailBodyPart, {k: v for k, v in p.items() if k != "content"})
        for p in body_parts
    ]


def parse_email(
    raw_email_bytes: bytes,
    *,
    extensions: bool = False,
    body_values: bool = True,
    body_structure: bool = False,
    preview: bool = True,
    options: ParseOptions = DEFAULT_PARSE_OPTIONS,
) -> JmapEmail | None:
    """Parse raw RFC 5322 bytes into a JMAP Email object (RFC 8621 §4).

    Output is a strict-JMAP-conformant dict by default. Server-set
    metadata properties (``id``, ``blobId``, ``threadId``, ``mailboxIds``,
    ``keywords``, ``size``, ``receivedAt``) are intentionally absent —
    they belong to the message store.

    The defaults follow RFC 8621 §4.2 ``defaultProperties`` for
    ``Email/get``: ``preview`` and ``bodyValues`` are emitted by
    default so a plain ``parse_email(raw)`` produces a
    spec-default-conformant Email object. Set them to ``False`` when
    parse-time cost matters on a hot path that doesn't need them.

    Parameters
    ----------
    raw_email_bytes : bytes
        The raw RFC 5322 message.
    extensions : bool, default False
        Emit the ``_ext`` sub-dict carrying project extensions outside
        the RFC 8621 wire shape: ``ext["defects"]`` (stdlib MIME
        defect class names) and ``ext["resent"]`` (Resent-* typed
        projection, present only when the wire actually carries any
        Resent-* header). Set ``True`` to read them.
    body_values : bool, default True
        Emit a top-level ``bodyValues`` map keyed by ``partId`` per
        RFC 8621 §4.1.5. Body parts then carry only metadata; the
        ``content`` field is removed from text/html parts (attachments
        keep their ``content: bytes`` extension regardless). Set to
        ``False`` to skip the ``bodyValues`` map and inline ``content``
        directly on every part — slightly cheaper for one-shot reads.
    body_structure : bool, default False
        Emit a top-level ``bodyStructure`` field — the recursive tree
        of every part. Adds the MIME-tree walk overhead.
    preview : bool, default True
        Compute ``preview``: a single-line ≤ 256-char plain-text excerpt.
        Set to ``False`` when you don't need it; the cost is one HTML
        strip + a unicode-space normalise per message.
    options : ParseOptions, default :data:`DEFAULT_PARSE_OPTIONS`
        Per-call resource caps (MIME nesting depth, total part count,
        per-header byte cap). See :class:`ParseOptions` for the
        attribute table. Pass a custom instance to widen / tighten the
        defaults independently of any other parse call in the process.

    Returns
    -------
    dict or None
        A JMAP Email object on success (see module docstring for the
        property table). ``None`` when the input cannot be parsed at
        all (empty bytes, wrong type, stdlib producing no
        :class:`email.message.Message`, an unhandled exception during
        the walk). Every failure is logged at WARNING level.

        Recoverable damage (a salvageable malformed header, an unknown
        encoding, etc.) does **not** trigger ``None`` — it surfaces in
        ``result["_ext"]["defects"]`` so callers can flag the message
        while still using its parsed fields.
    """
    return _parse_email(
        raw_email_bytes,
        extensions=extensions,
        body_values=body_values,
        body_structure=body_structure,
        preview=preview,
        options=options,
    )


def _parse_email(
    raw_email_bytes: bytes,
    *,
    extensions: bool,
    body_values: bool,
    body_structure: bool,
    preview: bool,
    options: ParseOptions,
) -> JmapEmail | None:
    """Implementation of ``parse_email``. Kept separate so the public
    function carries a clean docstring and signature while this carries
    the per-header view construction.

    Three header views are computed in lockstep during the parse walk:
    - ``decoded_by_name`` — ``dict[str, list[str]]`` keyed by lowercase
      header name. Every occurrence of every header in document order;
      scalar JMAP fields read ``[0]`` (first wins on duplication,
      matching stdlib ``email.message.Message[name]``).
    - ``wire_headers`` — every header in document order as
      ``(wire_case_name, decoded_value, raw_value)``; surfaced as
      ``parsed["headers"]`` (a JMAP ``EmailHeader[]``).
    - ``headers_blocks`` — ``list[dict[str, list[str]]]``. Each block
      ends with a ``Received`` header; everything above (earlier) it
      is in the same trust scope. Values inside a block are *always*
      ``list[str]`` so trusted-relays filters can index uniformly.

    Args:
        raw_email_bytes: Raw email data as bytes.

    Returns:
        Dict of parsed fields, or ``None`` on fundamental parse failure
        (logged at WARNING level). Never raises.
    """
    if not raw_email_bytes or not isinstance(raw_email_bytes, bytes):
        logger.warning(
            "parse_email: empty or non-bytes input (type=%s); returning None",
            type(raw_email_bytes).__name__,
        )
        return None

    try:
        message, section_defects = _read_message(raw_email_bytes, options)

        # Extract all headers, normalizing keys to lowercase. We use
        # ``raw_items()`` rather than ``items()`` to get the *raw*
        # string the parser stored (under compat32, BytesFeedParser
        # escapes non-ASCII bytes via ``surrogateescape``). The public
        # items() view wraps each value in a ``Header`` object whose
        # str() collapses lone surrogates to U+FFFD, irreversibly
        # destroying non-ASCII content (e.g. UTF-8 X-Gmail-Labels).
        # See ``_repair_surrogate_escaped`` for the recovery path.
        # Lowercase-keyed map of every occurrence of every header, in
        # document order. Scalar JMAP fields take ``[0]`` (first wins,
        # matching stdlib ``email.message.Message[name]`` semantics).
        decoded_by_name: dict[str, list[str]] = defaultdict(list)
        # First-occurrence raw value per header name (surrogate-repaired
        # but NOT RFC 2047 decoded), or for To, Cc and Bcc every occurrence,
        # to be joined with commas (RFC 5322 §4.5.3). Used by ``parse_address`` /
        # ``parse_addresses`` to defend against the PortSwigger
        # "Splitting the Email Atom" smuggling technique: pre-decoding
        # the whole header would let encoded-words inside the addr-spec
        # surface ``@``/``<``/``,`` as structural splitters.
        raw_addr_headers: dict[str, list[str]] = {}
        # Document-order header source-of-truth: each tuple is
        # ``(wire_case_name, decoded_value, raw_value)``. ``decoded_value``
        # has RFC 2047 + surrogate repair applied; ``raw_value`` is the
        # surrogate-repaired but otherwise-untouched header text.
        wire_headers: list[tuple[str, str, str]] = []
        # Lowercase-key view in document order, used to build
        # ``headers_blocks`` (Received-bounded trust scopes).
        lower_headers: list[tuple[str, str]] = []

        for k, v in message.raw_items():
            raw_value = _repair_surrogate_escaped(str(v))
            # Cap on individual header values, matching Postfix's
            # ``header_size_limit``. RFC 5322 §2.2.3 puts no limit on a
            # field ("may be indeterminately long" — folding makes it
            # unbounded while every line stays legal), so this is local
            # policy, and above it the quadratic hot spots in
            # ``_header_value_parser`` (gh-136063) start to hurt.
            #
            # Rejected, not truncated. Postfix discards the excess, but
            # it is rewriting a header, not asserting identity from one:
            # a byte cut lands mid-token and can *manufacture* a value
            # that was never sent. There is no generally safe cut point
            # for an arbitrary field — a shortened ``Received`` still
            # looks well-formed to the trust-scope logic — so a message
            # carrying one is refused rather than silently reshaped.
            #
            # Measured in octets, not characters: the value has already
            # been decoded from the wire, so a non-ASCII field is up to
            # 4x longer in bytes than in ``len()`` and a character count
            # would let it past a cap named for bytes.
            if (
                len(raw_value.encode("utf-8", "surrogateescape"))
                > options.max_header_value_bytes
            ):
                logger.warning(
                    "parse_email: header %s exceeds %d bytes; returning None",
                    k,
                    options.max_header_value_bytes,
                )
                return None
            # NUL bytes in headers would either reach a downstream text
            # store (PostgreSQL rejects \x00 in TEXT) or smuggle past a
            # naive C-string parser. Strip before any decode + before
            # the value lands in wire_headers.
            raw_value = _strip_nul_bytes(raw_value)
            decoded_value = decode_rfc2047_header(raw_value)
            key_lower = k.lower()
            wire_headers.append((k, decoded_value, raw_value))
            lower_headers.append((key_lower, decoded_value))

            decoded_by_name[key_lower].append(decoded_value)
            if key_lower in _MERGED_ADDRESS_FIELDS:
                raw_addr_headers.setdefault(key_lower, []).append(raw_value)
            else:
                raw_addr_headers.setdefault(key_lower, [raw_value])

        def _first_value(name: str) -> str:
            """Return the first decoded occurrence of ``name`` or ``""``.

            Centralizes the ``email.message.Message[name]`` semantic
            (first wins on duplication) for the scalar JMAP fields.
            """
            occurrences = decoded_by_name.get(name)
            return occurrences[0] if occurrences else ""

        # ─── Per-property JMAP shape construction ───
        # Subject: NFC-normalized text; ``None`` when header absent
        # (preserves spec null-vs-empty distinction).
        jmap_subject = _jmap_subject(
            decoded_by_name["subject"][0] if "subject" in decoded_by_name else None
        )

        # Address fields. Use the raw (surrogate-repaired but NOT RFC
        # 2047-decoded) header values to defend against PortSwigger
        # "Splitting the Email Atom" smuggling.
        truncated_address_lists: set[str] = set()
        refused_address_lists: set[str] = set()

        def _addrs(name: str) -> list[EmailAddress] | None:
            """Header-present → list (possibly empty after validation);
            header-absent → None. Spec mandates the null-vs-empty
            distinction (RFC 8621 §4.1.2.2)."""
            if name not in decoded_by_name:
                return None
            # ``options`` carries ``max_address_list_bytes``, the bound on
            # a hostile list (Dovecot CVE-2024-23184 class).
            addresses, refused, truncated, _group = _parse_address_list(
                ",".join(raw_addr_headers.get(name, ())), options
            )
            # Either way the reported list is shorter than the wire's.
            if truncated:
                truncated_address_lists.add(name)
            if refused:
                refused_address_lists.add(name)
            return _jmap_addresses(addresses)

        jmap_from = _addrs("from")
        jmap_sender = _addrs("sender")
        jmap_reply_to = _addrs("reply-to")
        jmap_to = _addrs("to")
        jmap_cc = _addrs("cc")
        jmap_bcc = _addrs("bcc")

        # MessageIds (Message-ID, In-Reply-To, References) — String[]
        # with CFWS + <> stripped. ``None`` when absent.
        jmap_message_id = _jmap_message_ids(_first_value("message-id"))
        jmap_in_reply_to = _jmap_message_ids(_first_value("in-reply-to"))
        jmap_references = _jmap_message_ids(_first_value("references"))

        # sentAt: ISO-8601 with offset. ``None`` when ``Date:`` is
        # absent — we do NOT synthesize ``now()`` (anti-conformant).
        jmap_sent_at = _jmap_iso_date(parse_date(_first_value("date")))

        # Defects collected from the stdlib parse + our recursive walks.
        # Populated by the walks below and harvested after body parsing —
        # see the collection site further down for why the order matters.
        defects: list[str] = []

        body_parts = _parse_message_content(message, options=options, defects=defects)
        text_body: list[EmailBodyPart] = body_parts["textBody"]
        html_body: list[EmailBodyPart] = body_parts["htmlBody"]
        attachments: list[EmailBodyPart] = body_parts["attachments"]
        encoding_problems: dict[str, bool] = body_parts.get("encoding_problems") or {}
        has_attachment = _compute_has_attachment(attachments)

        # ─── Assemble the JMAP Email object ───
        result: dict[str, Any] = {
            "subject": jmap_subject,
            "from": jmap_from,
            "sender": jmap_sender,
            "replyTo": jmap_reply_to,
            "to": jmap_to,
            "cc": jmap_cc,
            "bcc": jmap_bcc,
            "messageId": jmap_message_id,
            "inReplyTo": jmap_in_reply_to,
            "references": jmap_references,
            "sentAt": jmap_sent_at,
            "headers": _jmap_headers(wire_headers),
        }

        result["textBody"] = text_body
        result["htmlBody"] = html_body
        result["attachments"] = attachments
        result["hasAttachment"] = has_attachment

        # ─── Body content projections ───
        if preview:
            result["preview"] = _compute_preview(
                text_body,
                html_body,
                options.max_preview_chars,
                options.max_preview_scan_bytes,
            )
        if body_values:
            result["bodyValues"] = _build_body_values(
                text_body, html_body, encoding_problems
            )
            result["textBody"] = _strip_body_part_content(text_body)
            result["htmlBody"] = _strip_body_part_content(html_body)
        if body_structure:
            result["bodyStructure"] = _build_body_structure(message, options)

        # ─── Extensions (project-specific) ───
        if extensions:
            # The stdlib reads only header sections rewritten into fields it
            # takes as they are, so it records no defect of its own.
            # ``walk`` recurses once per level, at most ``max_mime_nesting_depth``.
            defects.extend(section_defects)
            for part in message.walk():
                defects.extend(part.structure_defects)
                _collect_ambiguity_defects(part, defects)
            _collect_message_ambiguity_defects(message, defects)

            ext: dict[str, Any] = {"defects": defects}
            # Resent-* typed projection. RFC 8621 §4.1.3 names only the
            # 11 base convenience properties; Resent-* is a §4.1.2
            # typed-projection idiom we pre-compute and surface here so
            # forwarded / resent mail handling doesn't have to walk
            # ``parsed["headers"]``. Only emit the sub-dict if any
            # Resent-* header is actually present on the wire.
            resent: dict[str, Any] = {
                "from": _addrs("resent-from"),
                "sender": _addrs("resent-sender"),
                "replyTo": _addrs("resent-reply-to"),
                "to": _addrs("resent-to"),
                "cc": _addrs("resent-cc"),
                "bcc": _addrs("resent-bcc"),
                "messageId": _jmap_message_ids(_first_value("resent-message-id")),
                "date": _jmap_iso_date(parse_date(_first_value("resent-date"))),
            }
            if any(v is not None for v in resent.values()):
                ext["resent"] = resent
            # After the ``resent`` projection: those ``_addrs`` calls feed
            # ``truncated_address_lists`` too, and ``defects`` is aliased
            # into ``ext``, so the append lands in ``_ext.defects``.
            if truncated_address_lists:
                defects.append("AddressListTruncatedDefect")
            if refused_address_lists:
                defects.append("InvalidAddressDefect")
            result["_ext"] = ext

        return cast(JmapEmail, result)

    except Exception as e:
        logger.exception("parse_email: unexpected error (%s); returning None", e)
        return None
