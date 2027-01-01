"""
RFC 5322 / MIME parser producing a JMAP Email object (RFC 8621 §4).

Conservative by design: we split the MIME tree, decode
Content-Transfer-Encoding and read charsets ourselves, showing only what
every reader reads alike ("Third-party parsers" in the README). Where
readers differ, a message is not refused here: a part is shown less
(unnamed, as an attachment of unknown type, without its content, or not at
all), with a defect. We read the header sections too; the stdlib
``compat32`` policy only holds the fields read and their parameters. An
address field has one reading or gives no address (see "Address lists"
below). Outbound composition is the composer's job (``composer.py``).

**Defense posture**: this parser must be hardened standalone. SMTP-in
is not the only feed — EML uploads, mbox / PST / IMAP imports,
forwards, drafts, etc. all reach this code directly without any
SMTP-layer normalization. Anything we want to defend against (bare-LF
end-of-DATA, NUL in headers, MIME bombs, smuggling, header injection)
must be guarded here, not assumed upstream.
"""

import base64
import hashlib
import logging
import os
import re
import unicodedata
from collections import Counter, defaultdict
from dataclasses import replace
from datetime import datetime
from datetime import timezone as dt_timezone
from email import policy as email_policy
from email.message import Message
from email.utils import parsedate_to_datetime
from typing import Any, cast

import idna

from . import charsets, dispositions, encoded_words, multipart
from .addresses import ascii_lower, is_valid_addr_spec, normalize_domain
from .filenames import sanitize_filename
from .header_section import read_header_section
from .options import DEFAULT_PARSE_OPTIONS, ParseOptions
from .preview import preview_text
from .types import EmailAddress, EmailBodyPart, EmailBodyPartExt, JmapEmail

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

# Subjects and display names are shown on one line: each run of line breaks
# and tabs, with the spaces around it, becomes one space, as rspamd reads it.
# A line break left in would give a push notification a second line of the
# sender's choosing. Each run of white space
# is read once: a leading ``[ ]*`` would rescan a run of spaces from each of
# them (seconds for a 100 KB subject).
_SUBJECT_SPACE_RUN_RE = re.compile("[ \t\n\x0b\x0c\r\x85\u2028\u2029]+")


def _one_line(text: str) -> str:
    return _SUBJECT_SPACE_RUN_RE.sub(
        lambda run: " " if run.group().strip(" ") else run.group(), text
    )


_SUBJECT_STRIPPED_TABLE = str.maketrans("", "", _BIDI_CONTROLS)

logger = logging.getLogger(__name__)

# Stdlib ``compat32`` is the lenient end of the policy spectrum: it
# returns raw header strings rather than parsed structured objects, and
# tolerates the malformed input that ``policy.default`` would surface
# as defects-into-exceptions. We pair it with raw-header access (see
# ``parse_email``) so non-ASCII 8-bit headers, surrogate escaped in the
# raw store (``header_section.stored_field``), get reassembled back to
# UTF-8 instead of being mangled into U+FFFD by the public
# ``Message.items()`` view.
_PARSE_POLICY = email_policy.compat32


# ─── The MIME tree ───
#
# The top-level header section is read in ``header_section``. Where a
# multipart body splits, the header sections of its parts and how a part's
# body decodes are read where every reader reads them alike (see
# ``multipart``). The fields
# read are stored in a stdlib ``Message`` as its parser would store them.
# Each multipart part gets the list of its parts as payload, each leaf its
# body as the stdlib keeps it (bytes as ASCII, surrogate escaped), so the
# rest of the parser walks stdlib ``Message`` objects as before.


class _Part(Message):
    """A stdlib message whose parts were split by ``_fill``."""

    def __init__(self, policy=_PARSE_POLICY):
        super().__init__(policy)
        # Its ``Content-Type`` (``_content_type``).
        self.media: multipart.MediaType | None = None
        # The boundary of a multipart part split, lowercased.
        self.boundary_key: bytes | None = None
        # The transfer encoding the part is decoded with, if any, and the body
        # of a leaf part as sent.
        self.transfer_encoding: str | None = None
        self.raw_body = b""
        # Where the part's body is in the body of ``tree``, which a message's
        # root part holds.
        self.span = (0, 0)
        self.tree: _Tree | None = None
        # A leaf whose body rspamd may decode and we do not
        # (``_fill``): it is not shown.
        self.undecodable = False
        # A multipart whose parts, or some of them, are left out (``_fill``).
        self.parts_left_out = False
        self.structure_defects: list[str] = []
        # Its own defects, once found (``_part_defects``). Not ``defects``:
        # that is the stdlib's list of ``MessageDefect``.
        self.own_defects: list[str] | None = None
        # Its ``Content-Disposition``, once read.
        self.disposition: dispositions.Disposition | None = None
        # Its fields by lowercased name, in order, as ``_part_with_fields``
        # sets them: they are not changed after.
        self.fields: dict[str, list[tuple[str, str]]] = {}

    def get(self, name, failobj=None):
        """``Message.get``, read from ``fields``: a lookup would otherwise
        read all the part's fields."""
        found = self.fields.get(name.lower())
        if not found:
            return failobj
        return self.policy.header_fetch_parse(*found[0])


def _part_with_fields(fields: list[tuple[str, str]]) -> _Part:
    """A part holding ``fields`` (``header_section.stored_field``) and no
    payload yet."""
    part = _Part()
    for name, value in fields:
        part.set_raw(name, value)
        part.fields.setdefault(name.lower(), []).append((name, value))
    return part


def _field_values(part: _Part, name: str) -> list[str]:
    """The values of the ``name`` fields of ``part``, as written."""
    return [value for _, value in part.fields.get(name, ())]


def _unfold(value: str) -> str:
    """A header value as rspamd holds it: a line break and the white space
    after it (``g_ascii_isspace``, without VT) are a space, a NUL is
    dropped, and so is the white space it starts with."""
    unfolded = re.sub(r"[\r\n][\r\n \t\f]*", " ", value).replace("\x00", "")
    return unfolded.lstrip(" \t\n\f\r")


def _disposition_fields(part: _Part) -> list[str]:
    """The ``Content-Disposition`` values of ``part``, unfolded."""
    return [_unfold(v) for v in _field_values(part, "content-disposition")]


def _type_fields(part: _Part) -> list[str]:
    """The ``Content-Type`` values of ``part``, unfolded."""
    return [_unfold(v) for v in _field_values(part, "content-type")]


def _disposition(part: _Part) -> dispositions.Disposition:
    """``part``'s ``Content-Disposition``, read once."""
    if part.disposition is None:
        part.disposition = dispositions.read(
            _disposition_fields(part), _type_fields(part)
        )
    return part.disposition


_QUOTED_VALUE_RE = re.compile(r'"(?:[^"\\]|\\.)*"', re.DOTALL)
# From the last line break only: linear on a value full of folds.
_FOLD_IN_TYPE_OR_PARAM_RE = re.compile(r"/[ \t]*[\r\n]|[\r\n][ \t]*[/=]")
# Far more than mailers write.
_MAX_MULTIPART_PARAMS = 100


def _media_type(value: str) -> multipart.MediaType | None:
    """A ``Content-Type`` value; None if it does not read, or if mail-parser
    may take a multipart that rspamd splits as one part, losing its
    boundary: it keeps a form feed in the type or the parameter name, ends
    either at a line break (``boundary<CRLF> =b``), misreads the parameter
    after an RFC 2231 one without value or name (``a*=""; boundary=b``) and
    stops after 1000 parameters."""
    media = multipart.media_type(_unfold(value))
    if media is None or media.type != "multipart":
        return media
    if (
        "\f" in value
        or _FOLD_IN_TYPE_OR_PARAM_RE.search(_QUOTED_VALUE_RE.sub('""', value))
        or any(
            p.name.startswith("*") or ("*" in p.name and not p.value.rpartition("'")[2])
            for p in media.params
        )
        or len(media.params) > _MAX_MULTIPART_PARAMS
    ):
        return None
    return media


def _content_type(part: _Part) -> multipart.MediaType | None:
    """``part``'s ``Content-Type``: None without one, ``multipart.OPAQUE``
    when one does not read or they differ."""
    read = [_media_type(value) for value in _field_values(part, "content-type")]
    if not read:
        return None
    if None in read:
        part.structure_defects.append("MalformedContentTypeDefect")
        return multipart.OPAQUE
    if len({_media_key(media) for media in read}) > 1:
        # ``ConflictingContentTypeDefect``.
        return multipart.OPAQUE
    return read[0]


def _names_multipart(part: _Part) -> bool:
    """Whether a ``Content-Type`` of ``part`` mentions a multipart."""
    return any("multipart" in v.lower() for v in _field_values(part, "content-type"))


# mail-parser 1.0.6 skips the fields past the first 1 MiB of a header section.
# It skips them everywhere once it has read 2^16 (65536) fields or 2^18 (262144)
# values (addresses, ids, keywords, parameters, names it does not know), carried
# messages included. It then decodes no part.
_THIRD_PARTY_MAX_SECTION = 1 << 20
_THIRD_PARTY_MAX_FIELDS = 1 << 16
_THIRD_PARTY_MAX_VALUES = (1 << 18) - 1


class _HeaderBudget:
    """The fields and values mail-parser may still read in a message."""

    def __init__(self) -> None:
        self.fields = _THIRD_PARTY_MAX_FIELDS
        self.values = _THIRD_PARTY_MAX_VALUES

    def exceeded(self) -> bool:
        """Whether it may skip fields."""
        return self.fields < 0 or self.values < 0

    def count(self, fields: list[tuple[str, str]]) -> None:
        """Count ``fields``, each for the most values it may hold: one per
        separator of an address list, of ids or of parameters, and two."""
        self.fields -= len(fields)
        for _name, value in fields:
            self.values -= 2 + max(
                value.count(",") + value.count(";") + value.count(":"),
                value.count(">"),
                value.count("="),
            )

    def count_unread(self, data: bytes) -> None:
        """Count the most fields and values ``data`` may hold, however it is
        read."""
        fields = data.count(b":")
        self.fields -= fields
        self.values -= 3 * fields + sum(map(data.count, (b",", b";", b">", b"=")))


class _Tree:
    """The body a message's parts are cut from, the lines of it a reader
    may take as delimiters (found once, when there is a multipart), how
    many parts were made, how many octets of ``Content-*`` values may still
    be read, and what mail-parser may still read (``headers``, shared with
    the messages carried)."""

    def __init__(
        self, body: bytes, options: ParseOptions, headers: _HeaderBudget | None = None
    ):
        self.body = body
        self.options = options
        # The message is one, as the walks over the parts count it.
        self.parts = 1
        self.lines: multipart.Lines | None = None
        self.mime_header_bytes = options.max_mime_header_bytes
        self.headers = headers or _HeaderBudget()

    def may_read(self, fields: list[tuple[str, str]], size: int) -> bool:
        """Count ``fields``, the header section of ``size`` octets, against
        ``max_mime_header_bytes`` (``Content-*`` values only) and what
        mail-parser reads. False once over either."""
        # Stored with one character per octet (``stored_field``).
        mime = [value for name, value in fields if name.lower().startswith("content-")]
        self.mime_header_bytes -= sum(map(len, mime))
        self.headers.count(fields)
        return (
            self.mime_header_bytes >= 0
            and not self.headers.exceeded()
            and not (mime and size > _THIRD_PARTY_MAX_SECTION)
        )


def _fill(
    part: _Part,
    tree: _Tree,
    start: int,
    end: int,
    depth: int,
    inherited: str | None = None,
    enclosing: tuple[bytes, ...] = (),
) -> None:
    """Give ``part`` its payload: the parts of ``tree.body[start:end]`` when
    it is multipart, else that text. ``enclosing`` holds the boundaries
    of the multiparts around it, lowercased.

    A multipart part has no parts, its content not shown as an attachment
    or otherwise, past ``max_mime_nesting_depth`` or ``max_mime_parts``, or
    when its boundary does not read (``multipart.boundary``). A part whose
    header section does not read (``multipart.part_section``), or past
    ``max_mime_header_bytes``, is an empty attachment of unknown type.

    A leaf is ``undecodable`` when rspamd may decode it and we do not: a
    ``Content-Transfer-Encoding`` not read here, or none and data that looks
    like base64 in a multipart whose encoding is base64 or not read here
    (``inherited``, that multipart's defect, which the leaf gets), which
    rspamd then decodes it with. So is a part whose
    ``Content-Type`` does not read and names a multipart: rspamd may split
    it and read its parts, decoded, not the part as sent. When such a part,
    one of a digest, or a carried message, names the boundary of a
    multipart around it (``multipart.names_boundary_of``), the structure is
    ``BoundaryReuseAmbiguousStructure``.
    """
    encodings = _field_values(part, "content-transfer-encoding")
    if encodings:
        part.transfer_encoding = multipart.transfer_encoding(
            [_unfold(v) for v in encodings]
        )
        inherited = {
            None: "UnrecognizedTransferEncodingDefect",
            "base64": "InvalidMultipartContentTransferEncodingDefect",
        }.get(part.transfer_encoding)
    media = part.media = _content_type(part) if part.media is None else part.media
    part.span = (start, end)
    if media is None or media.type != "multipart":
        data = part.raw_body = tree.body[start:end]
        part.set_payload(data.decode("ascii", "surrogateescape"))
        encoded = bool(not encodings and inherited and multipart.looks_base64(data))
        if encoded:
            part.structure_defects.append(str(inherited))
        part.undecodable = (
            "MalformedPartHeaderDefect" in part.structure_defects
            or (bool(encodings) and part.transfer_encoding is None)
            or encoded
            or (media is multipart.OPAQUE and _names_multipart(part))
        )
        return
    children: list[Message] = []
    # A list payload is how the stdlib holds parts; typeshed leaves it out.
    part.set_payload(cast(Any, children))
    part.parts_left_out = True
    if depth > tree.options.max_mime_nesting_depth:
        logger.warning(
            "MIME nesting depth %d exceeds limit %d; parts not read",
            depth,
            tree.options.max_mime_nesting_depth,
        )
        part.structure_defects.append("MimeNestingLimitDefect")
        return
    plain = [param.value for param in media.params if param.name == "boundary"]
    rfc2231 = any(param.name.startswith("boundary*") for param in media.params)
    if rfc2231:
        # Readers apply its charset and join its pieces differently.
        part.structure_defects.append("Rfc2231BoundaryDefect")
    if not any(plain):
        if not rfc2231:
            part.structure_defects.append("NoBoundaryInMultipartDefect")
    elif any("=?" in value for value in plain):
        # RFC 2047 §5 forbids it; some readers decode it.
        part.structure_defects.append("EncodedWordInBoundaryDefect")
        return
    written = multipart.boundary(media)
    if written is None:
        # Several values are ``ConflictingBoundaryParameterDefect``.
        if len(set(plain)) == 1 and plain[0] and not rfc2231:
            part.structure_defects.append("InvalidBoundaryDefect")
        return
    if tree.lines is None:
        tree.lines = multipart.Lines(tree.body)
    key = part.boundary_key = written.encode().lower()
    found = multipart.split(tree.lines, start, end, written)
    # One boundary begins another (Foxmail's ``…=----`` does not alone): a
    # reader comparing the beginning of a line (RFC 2046 §5.1.1), or
    # dropping a final "--" (``x--`` and the closing line of ``x``), takes
    # the delimiter lines of one for the other's. The same boundary is
    # ``BoundaryReuseAmbiguousStructure``.
    if found.ambiguous or any(
        other != key and (other.startswith(key) or key.startswith(other))
        for other in enclosing
    ):
        part.structure_defects.append("AmbiguousDelimiterDefect")
    if not found.found:
        part.structure_defects.append("StartBoundaryNotFoundDefect")
        return
    if not found.closed:
        part.structure_defects.append("CloseBoundaryNotFoundDefect")
    part.preamble = tree.body[slice(*found.preamble)].decode("ascii", "surrogateescape")
    part.epilogue = tree.body[slice(*found.epilogue)].decode("ascii", "surrogateescape")
    part.parts_left_out = False
    for part_start, part_end in found.parts:
        if tree.parts >= tree.options.max_mime_parts:
            logger.warning(
                "MIME part count exceeds limit %d; parts not read",
                tree.options.max_mime_parts,
            )
            part.structure_defects.append("MimePartLimitDefect")
            part.parts_left_out = True
            return
        tree.parts += 1
        section = multipart.part_section(
            tree.body, part_start, part_end, tree.options.max_header_fields
        )
        if not section.alike:
            tree.headers.count_unread(
                multipart.first_lines(tree.body, part_start, part_end)
            )
        limited = section.alike and not tree.may_read(
            section.fields, section.body_start - part_start
        )
        if limited:
            section = multipart.PartSection([], part_start, False)
        child = _part_with_fields(section.fields)
        if limited:
            child.structure_defects.append("MimeHeaderLimitDefect")
        if not section.alike:
            child.structure_defects.append("MalformedPartHeaderDefect")
            child.media = multipart.OPAQUE
        if section.nul:
            child.structure_defects.append("NulInHeaderDefect")
        if media.subtype == "digest":
            # RFC 2046 §5.1.5.
            child.set_default_type("message/rfc822")
        _fill(
            child,
            tree,
            section.body_start,
            part_end,
            depth + 1,
            inherited,
            (*enclosing, key),
        )
        if (
            _part_type(child).startswith("message/")
            or (
                child.media is multipart.OPAQUE
                # mail-parser takes a part of a digest it cannot read for a
                # message.
                and (
                    media.subtype == "digest"
                    or multipart.names_composite(tree.body, part_start, part_end)
                )
            )
        ) and multipart.names_boundary_of(
            tree.body, part_start, part_end, (*enclosing, key)
        ):
            # Readers that split it (rspamd, mail-parser) take delimiter
            # lines of a multipart around it for its own.
            child.structure_defects.append("BoundaryReuseAmbiguousStructure")
        children.append(child)


def _read_message(
    raw: bytes, options: ParseOptions = DEFAULT_PARSE_OPTIONS
) -> tuple[_Part, list[str]]:
    """The MIME tree of ``raw`` and the defects of its header section.

    The header section is read by ``read_header_section``; the body is split
    by ``_fill``, unless the message's own fields are past
    ``max_mime_header_bytes`` or mail-parser's limits
    (``MimeHeaderLimitDefect``).
    """
    fields, body, section_defects = read_header_section(raw, options.max_header_fields)
    message = _part_with_fields(fields)
    message.tree = _Tree(body, options)
    if not message.tree.may_read(fields, len(raw) - len(body)):
        return message, [*section_defects, "MimeHeaderLimitDefect"]
    _fill(message, message.tree, 0, len(body), 0)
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


_SURROGATE_ESCAPED = re.compile("[\udc80-\udcff]")


def _repair_surrogate_escaped(text: str) -> str:
    """Read the raw 8-bit header bytes the stdlib keeps as surrogates
    (U+DC80..U+DCFF) as rspamd reads them: UTF-8, each byte that is no
    UTF-8 as U+FFFD (``encoded_words.raw_text``)."""
    if not _SURROGATE_ESCAPED.search(text):
        return text
    try:
        as_bytes = text.encode("utf-8", errors="surrogateescape")
    except UnicodeEncodeError:
        return text
    return encoded_words.raw_text(as_bytes)


def decode_rfc2047_header(header_text: str) -> str:
    """Decode the RFC 2047 encoded words of a header value
    (``encoded_words``).

    Raw 8-bit bytes (surrogate-escaped) are read as UTF-8, each invalid one
    as U+FFFD. Folds are unfolded to single spaces. Control characters other
    than white space become "?", as rspamd shows them; the other white space
    is kept, for ``_clean_display_name`` and ``_jmap_subject`` to make a
    space.

    The input is cut at ``DEFAULT_PARSE_OPTIONS.max_header_value_bytes``
    characters, whatever options the caller parses with: a MIME part's
    header, unlike the message's, reaches here unchecked, and so do To, Cc
    and Bcc, cut later at ``max_address_list_bytes``.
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
    # A surrogate that stands for no byte cannot come off the wire.
    header_text_str = _UNESCAPED_SURROGATE.sub(
        "\N{REPLACEMENT CHARACTER}", header_text_str
    )
    return encoded_words.decode(header_text_str.encode("utf-8", "surrogateescape"))


_UNESCAPED_SURROGATE = re.compile("[\ud800-\udc7f\udd00-\udfff]")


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
    Only a pair of quotes around the whole name is removed, so other
    apostrophes survive (``O'Brien``, ``'t Hooft``, Google Groups'
    ``'John Doe' via Group``).
    """
    if len(name) >= 2 and name[0] == name[-1] == "'":
        return name[1:-1]
    return name


def _clean_display_name(name: str) -> str:
    """Decode a display name and make it safe to show.

    RFC 2047 encoded-words are decoded, single quotes around the name go
    away, and the name is put on one line (``_one_line``): a consumer that
    writes the name into an outbound header would otherwise add a header
    line. Same class as Apache James CVE-2024-21742 / CPython CVE-2024-6923.
    Controls are "?" already (``decode_rfc2047_header``); bidi controls are
    removed (see ``_BIDI_CONTROLS``).
    """
    return clean_display_name(_strip_name_quotes(decode_rfc2047_header(name or "")))


def clean_display_name(name: str) -> str:
    """A decoded display name as the parser gives it: controls as "?", on
    one line, without the characters of ``UNSAFE_NAME_CHARACTERS``. For
    names a store kept from before."""
    name = encoded_words.controls_as_question_marks(name)
    return _one_line(name).translate(_NAME_INJECTION_TABLE).strip()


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
    """One entry of an address list, as positions in its value."""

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
    broken senders write ``a@x.com; b@y.com`` and most readers split
    there. A ``,`` or ``:`` inside an angle-addr belongs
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

    White space between words becomes one space; inside a quoted-string
    it is kept, but for the line breaks of a fold (RFC 8621 §4.1.2.3).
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
        if not in_quote and char.isspace():
            if out and out[-1] != " ":
                out.append(" ")
            index += 1
            continue
        if in_quote:
            if char == '"':
                in_quote = False
            elif char not in "\r\n":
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
    return "".join(out).strip()


# RFC 5322 §3.2.2 ``FWS``: other white space (NBSP, U+2028, VT...) is text.
_FOLDING_WHITE_SPACE = " \t\r\n"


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
        elif char in _FOLDING_WHITE_SPACE:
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


# RFC 5322 §3.2.3 ``dot-atom-text``, with RFC 6532's UTF-8 but no white
# space or control character.
_ATEXT = r"[^\s\x00-\x1f\x7f-\x9f()<>\[\]:;@\\,.\"]+"
_DOT_ATOM_TEXT_RE = re.compile(rf"{_ATEXT}(?:\.{_ATEXT})*")
_DOMAIN_LITERAL_RE = re.compile(r"\[[!-Z^-~]*\]")


def _has_current_domain(text: str) -> bool:
    """Whether the domain of *text*, an addr-spec with its comments, is in
    RFC 5322's current form (§3.4.1) and, when not ASCII, a U-label domain.

    Comments and white space are allowed only around it. Between the dots
    (``bank .test``, obsolete syntax, §4.4) rspamd keeps them in the
    domain, so its DMARC check cannot fail where we show ``bank.test``. A
    byte that is no UTF-8 leaves no domain to check. A domain that IDNA
    maps to another (``bank\\u200b.test`` to ``bank.test``) shows as one
    and is checked as the other: only case may differ, and a U-label is
    NFC (RFC 5891 §5.3), which ``lower()`` alone lets through for the
    Kelvin, Ångström and Ohm signs (``ban\\u212a.test``).
    """
    domain = _split_comments(text)[0].rpartition("@")[2]
    domain = domain.strip(_FOLDING_WHITE_SPACE)
    try:
        domain = _octets(domain).decode("utf-8")
    except UnicodeDecodeError:
        return False
    if _DOMAIN_LITERAL_RE.fullmatch(domain):
        return True
    if not _DOT_ATOM_TEXT_RE.fullmatch(domain):
        return False
    if domain.isascii():
        return True
    a_label = normalize_domain(domain)
    try:
        return (
            a_label.isascii()
            and unicodedata.is_normalized("NFC", domain)
            and idna.decode(a_label) == domain.lower()
        )
    except idna.IDNAError:
        return False


def _has_malformed_address(value: str) -> bool:
    """Whether a mailbox of the address list *value*, as written, has a
    domain not in its current form (:func:`_has_current_domain`), a source
    route, or another domain to rspamd: ``bank.test;`` in
    ``<x;ceo@bank.test;``, whose DMARC check cannot fail. Entries that give
    no mailbox are left out."""
    entries = _scan_address_list(value)[0]
    read = _lenient_domains(value)
    for entry in entries:
        if entry.broken or len(entry.angles) > 1:
            continue
        mailbox = _entry_mailbox(value, entry)
        if mailbox and len(read) < 2 and read != [_written_domain(mailbox[1])]:
            return True
        if entry.angles:
            start, end = entry.angles[0]
            text = value[start + 1 : end]
            if _split_comments(text)[0].strip(_FOLDING_WHITE_SPACE).startswith("@"):
                return True
        else:
            text = value[entry.start : entry.end]
        if "@" in _split_comments(text)[0] and not _has_current_domain(text):
            return True
    return False


def _strip_comments_leniently(value: str) -> str:
    """*value* without its comments. Unlike in :func:`_split_comments`, a
    backslash escapes everywhere and ``[`` is ordinary text."""
    out: list[str] = []
    in_quote = False
    depth = 0
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\":
            if not depth:
                out.append(value[index : index + 2])
            index += 2
            continue
        if depth:
            depth += (char == "(") - (char == ")")
        elif char == "(" and not in_quote:
            depth = 1
        else:
            if char == '"':
                in_quote = not in_quote
            out.append(char)
        index += 1
    return "".join(out)


# A quoted-string (its content, its closing quote if any), the start of a
# ``<…>``, a separator, an ``@``, white space, or other text.
_ADDRESS_TOKEN_RE = re.compile(
    r'"((?:\\.|[^"\\])*)("?)|[<,;@]|\s+|[^\s"<,;@]+', re.DOTALL
)
_QUOTED_PAIR_RE = re.compile(r"\\.", re.DOTALL)
_QUOTE_OR_ANGLE_END_RE = re.compile(r'[">]')
_TO_QUOTE_RE = re.compile(r'(?:\\.|[^"\\])*')
_AT_AFTER_QUOTE_RE = re.compile(r'"\s*@')


def _lenient_angle_end(value: str, start: int) -> int:
    """Where rspamd ends the ``<`` at *start*: after the next ``>``, or at
    the end. A ``>`` between two quotes, the second before an ``@``, is
    passed over (``<"a>b"@x.test>``), whatever each quote is."""
    pos = start + 1
    scanned = pos
    while (match := _QUOTE_OR_ANGLE_END_RE.search(value, pos)) is not None:
        pos = match.end()
        if match[0] == ">":
            return pos
        if match.start() >= scanned:
            # Not repeated from the quotes passed over: quadratic.
            quoted = _TO_QUOTE_RE.match(value, pos)
            scanned = quoted.end() if quoted else pos
            if (at := _AT_AFTER_QUOTE_RE.match(value, scanned)) is not None:
                pos = at.end()
    return len(value)


def _written_domain(address: str) -> str:
    """What follows the last ``@`` of *address*, in lower case; ``""`` with
    no ``@``."""
    _, at, domain = address.rpartition("@")
    return domain.strip(_FOLDING_WHITE_SPACE).lower() if at else ""


# ``"local part"@domain`` in ASCII, which rspamd reads whole.
_QUOTED_ADDRESS_RE = re.compile(
    r'\s*"(?:[ !#-\[\]-~]|\\[ -~])*"\s*@\s*'
    r"[a-z0-9]+(?:-+[a-z0-9]+)*(?:\.[a-z0-9]+(?:-+[a-z0-9]+)*)*\s*>",
    re.ASCII | re.IGNORECASE,
)


def _lenient_angle_domain(text: str) -> str:
    """The domain rspamd reads in *text*, what follows a ``<``. An address
    it finds invalid ends at the first ``>``, even one in quotes: it reads
    ``x.test`` in ``<a" <b@x.test>"@,<c@y.test>``."""
    if _QUOTED_ADDRESS_RE.fullmatch(text) is None:
        text = text.partition(">")[0]
    return _written_domain(text.removesuffix(">"))


def _lenient_domains(value: str) -> list[str]:
    """The domain of each address rspamd 4.3.4 reads in the address list
    *value* (``rspamd_email_address_from_mime``), valid or not: one per
    ``<…>``, and one per text outside quotes that holds, or follows, an
    ``@``.

    Once a quoted-string held a ``<``, an ``@`` in quotes counts as one
    outside, and a value that ends inside quotes gives an address: the text
    after its last ``<``. ``a@x.test, "y <b@y.test>`` is two.
    """
    value = _strip_comments_leniently(value)
    domains: list[str] = []
    # Where the text since the last address, separator or quote starts;
    # whether there is an "@" since the last address.
    start: int | None = None
    seen_at = seen_angle = False
    pos = 0
    while (match := _ADDRESS_TOKEN_RE.match(value, pos)) is not None:
        text = match[0]
        pos = match.end()
        if text.isspace():
            continue
        if text[0] == '"':
            before, angle, after = _QUOTED_PAIR_RE.sub("", match[1]).partition("<")
            seen_at = seen_at or "@" in (before + after if seen_angle else after)
            seen_angle = seen_angle or bool(angle)
            start = None
            if not match[2]:
                if seen_at and seen_angle:
                    domains.append(
                        _lenient_angle_domain(value[value.rindex("<") + 1 :])
                    )
                return domains
        elif text == "<":
            pos = _lenient_angle_end(value, match.start())
            domains.append(_lenient_angle_domain(value[match.end() : pos]))
            start = None
            seen_at = False
        elif text in ",;":
            if start is not None and seen_at:
                domains.append(_written_domain(value[start : match.start()]))
                seen_at = False
            start = None
        else:
            start = match.start() if start is None else start
            seen_at = seen_at or text == "@"
    if start is not None and seen_at:
        domains.append(_written_domain(value[start:]))
    return domains


def _addr_spec(text: str) -> str | None:
    """Return the address *text* holds, or None when it is not exactly one
    addr-spec."""
    bare = _bare_addr_spec(text)
    return bare if is_valid_addr_spec(bare) else None


# A source route up to its ":", which may sit in a domain-literal hop
# (``@[IPv6:::1]``).
_ROUTE_RE = re.compile(r"((?:[^:\[]|\[[^\]]*\])*):")


def _angle_addr_spec(inner: str) -> str | None:
    """Return the address inside ``<…>``, or None.

    An obsolete source route (RFC 5322 §4.4) goes away:
    ``<@relay.test,@x.test:user@example.com>`` gives ``user@example.com``.
    Each hop must be ``@`` and a domain: anything else, a quote included,
    would let the ``:`` that ends the route sit inside a quoted-string.
    """
    bare = _split_comments(inner)[0].strip()
    if bare.startswith("@"):
        route = _ROUTE_RE.match(bare)
        if route is None:
            return None
        hops = [hop.strip() for hop in route.group(1).split(",")]
        if not all(hop.startswith("@") and _addr_spec("x" + hop) for hop in hops):
            return None
        bare = bare[route.end() :]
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


def _octets(value: str) -> bytes:
    """``value`` as the bytes it was read from."""
    try:
        return value.encode("utf-8", "surrogateescape")
    except UnicodeEncodeError:
        # A lone surrogate that is no escaped byte, from a caller's string.
        return value.encode("utf-8", "surrogatepass")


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
    encoded = _octets(value)
    truncated = len(encoded) > cap
    if truncated:
        logger.warning("Address-list header exceeds %d bytes; truncating", cap)
        # A character cut in two lands in the last entry, which is dropped.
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


def _parse_address_fields(
    values: list[str], options: ParseOptions
) -> tuple[list[tuple[str, str]], int, bool]:
    """``_parse_address_list`` over the values of the fields of one name,
    such as two To fields, without the group flag.

    RFC 5322 §4.5.3 reads repeated destination fields as their address
    lists joined with a comma. Each value is parsed on its own, which gives
    the same mailboxes for address lists, so that a broken one does not run
    into the next: ``a@x.test (`` then ``b@y.test)`` give no address, not
    ``a@x.test`` named ``,b@y.test``. Together the values are held to
    ``max_address_list_bytes``.
    """
    mailboxes: list[tuple[str, str]] = []
    refused = 0
    truncated = False
    budget = options.max_address_list_bytes
    for value in values:
        if budget <= 0:
            # Nothing more fits: not parsed, nor logged again per field.
            truncated = truncated or bool(value)
            continue
        found, bad, cut, _group = _parse_address_list(
            value, replace(options, max_address_list_bytes=max(budget, 0))
        )
        mailboxes += found
        refused += bad
        truncated = truncated or cut
        budget -= len(_octets(value))
    return mailboxes, refused, truncated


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
        # Cut: the value is the sender's, up to max_header_value_bytes, and
        # the error repeats it.
        logger.warning(
            "Could not parse date string %r: %s", date_str[:100], type(e).__name__
        )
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
# Repeated, they give ``DuplicateScalarHeaderDefect``: readers may each show
# another. Reply-To fields are shown only when they agree
# (``ConflictingReplyToDefect``).
_SHOWN_ONCE_HEADERS = _RFC5322_SINGLETON_HEADERS - _MERGED_ADDRESS_FIELDS - {"reply-to"}


def _flatten_param(value: Any) -> str:
    """A ``get_params`` value as a string: of an RFC 2231 one, a
    ``(charset, language, value)`` tuple, the value, charset not applied."""
    if isinstance(value, tuple):
        value = value[-1]
    return str(value).strip()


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
    """Yield ``(name, value)`` for the MIME-structural headers, values as
    ``Message.items`` gives them."""
    for key in _MIME_RELEVANT_HEADERS:
        for name, value in cast(_Part, part).fields.get(key, ()):
            yield name, str(part.policy.header_fetch_parse(name, value))


# Content types whose payload this parser reports as one opaque
# attachment and does not look inside. ``message/rfc822`` is deliberately
# absent: it fires on every forwarded message, so it would be noise
# rather than signal (the README says as much). These two are not
# ordinary mail —
#
#   message/partial       RFC 2046 §5.2.2 splits one message across
#                         several, so the payload only exists after a
#                         reassembly that a program reading one message
#                         never does.
#   message/external-body the content is fetched from elsewhere and is
#                         not in this message at all.
#
# — and both are long-standing ways to put something in front of a reader
# that no program checking the message ever saw.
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
    # sender shows one identity to the program that authenticated the
    # message and another to the human who reads it (CERT VU#517845;
    # "Weak Links in Authentication Chains", USENIX 2020).
    if counts.get("from", 0) > 1:
        defects.append("DuplicateFromDefect")
    authors = _field_values(cast(_Part, message), "from")
    if any(_has_malformed_address(value) for value in authors):
        defects.append("MalformedFromAddressDefect")
    # rspamd checks no DMARC on a From with more than one address (RFC 9989
    # §5.3.1), which the reader is shown as one sender among others (§11.5).
    if any(len(_lenient_domains(value)) > 1 for value in authors):
        defects.append("MultipleFromAddressesDefect")
    if any(counts.get(h, 0) > 1 for h in _SHOWN_ONCE_HEADERS):
        defects.append("DuplicateScalarHeaderDefect")

    # MIME syntax with no MIME-Version to license it. We parse it; a
    # strict receiver treats the body as flat text and never sees the
    # parts — including their attachments.
    if not counts.get("mime-version") and (
        message.is_multipart() or message.get("content-transfer-encoding")
    ):
        defects.append("MissingMimeVersionDefect")


def _media_key(media: multipart.MediaType | None) -> tuple[Any, ...] | None:
    """A ``Content-Type`` as compared with another: its type, subtype and
    parameter values, quoted or not, the parameters of different names in
    any order. Readers take the first or the last of a repeated one, so its
    values keep their order. A charset is compared without case (RFC 2046
    §4.1.2)."""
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


_COMMENT_RE = re.compile(r"\([^()]*\)")


def _unread_media_key(value: str) -> tuple[str, str, str] | None:
    """A ``Content-Type`` we cannot read, as a lenient reader may take it:
    its type and subtype before any ";" or comment, then the rest as
    written. None when it names no type: no reader takes one from it."""
    text = " ".join(_COMMENT_RE.sub(" ", _unfold(value)).split())
    head, _, rest = text.partition(";")
    kind, slash, subtype = head.partition("/")
    if not (slash and kind.strip() and subtype.strip()):
        return None
    return (kind.strip().lower(), subtype.strip().lower(), rest.strip())


def _collect_ambiguity_defects(part: Message, defects: list[str]) -> None:
    """Record MIME constructs that different parsers resolve differently.

    None of these stop us producing output: where readers differ, we show
    less (a part unnamed or not shown, a body undecoded). But each is a
    point where a program that checks the message and a mail client can
    disagree about what it contains ("Email Smuggling with Differential Fuzzing of MIME Parsers",
    Andarzian, Meyers & Poll, 2025), so a consumer with a refusal or
    quarantine policy needs to see them.

    They are surfaced as ``_ext.defects`` entries alongside the stdlib
    ones: a signal, not a verdict.
    """
    # As written, as ``_fill`` reads them: ``get_all`` gives a ``Header``, not
    # a string, for a value holding a byte past ASCII.
    content_types = _field_values(cast(_Part, part), "content-type")
    encodings = _field_values(cast(_Part, part), "content-transfer-encoding")

    # Duplicate structural headers: readers take the first or the last, which
    # changes the media type, and with it whether the body is one blob of
    # text or a multipart tree. We read them only when they are the same
    # (``_content_type``, ``multipart.transfer_encoding``).
    if len(content_types) > 1:
        defects.append("DuplicateContentTypeDefect")
        keys = {
            _media_key(_media_type(v)) or _unread_media_key(v) for v in content_types
        }
        if len(keys) > 1:
            defects.append("ConflictingContentTypeDefect")
    if len(encodings) > 1:
        defects.append("DuplicateTransferEncodingDefect")
        if len({_unfold(v).strip(" \t").lower() for v in encodings}) > 1:
            defects.append("ConflictingTransferEncodingDefect")

    # An encoding not named as RFC 2045 §6.1 names it
    # (``multipart.transfer_encoding``). The body is not shown: rspamd
    # decodes "base64;" or "x-uuencode".
    transfer_encoding = cast(_Part, part).transfer_encoding
    if encodings and transfer_encoding is None:
        defects.append("UnrecognizedTransferEncodingDefect")
    if part.is_multipart():
        # RFC 2045 §6.4. rspamd passes base64 on to the parts without one
        # (``_fill``).
        if transfer_encoding not in (None, *multipart.IDENTITY_ENCODINGS):
            defects.append("InvalidMultipartContentTransferEncodingDefect")
    else:
        # RFC 2046 §5.2.1. Readers decode it all the same.
        if _part_type(part) == "message/rfc822" and transfer_encoding in (
            "base64",
            "quoted-printable",
        ):
            defects.append("EncodedMessageDefect")
        # Damaged encoded data, which decoders read differently (RFC 2045
        # §6.7, §6.8): it is not shown (``_decoded_part_body``).
        raw_body = cast(_Part, part).raw_body
        if (
            transfer_encoding == "quoted-printable"
            and multipart.decode_quoted_printable(raw_body) is None
        ):
            defects.append("InvalidQuotedPrintableDefect")
        if transfer_encoding == "base64" and multipart.decode_base64(raw_body) is None:
            defects.append("InvalidBase64Defect")
        # Shown up to the first "=": a stock rspamd reads on.
        elif transfer_encoding == "base64" and multipart.base64_after_padding(raw_body):
            defects.append("Base64DataAfterPaddingDefect")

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
    # Ours and the stdlib's: ``boundary=a boundary=b`` is no Content-Type to
    # us, one boundary (``a boundary=b``) to the stdlib.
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

    # RFC 2047 encoded-words are not permitted in MIME parameters — RFC
    # 2231 is the mechanism for non-ASCII there. Senders use them anyway,
    # and receivers split: some decode, some show the raw ``=?…?=``. We
    # decode, so an attachment can carry one name past a program that
    # doesn't and a different one to the user.
    for _key, value in list(ct_params) + list(cd_params):
        flat = _flatten_param(value)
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
    # compared decoded: Thunderbird sends ``name="=?UTF-8?…?="`` with the
    # same name in ``filename*``. RFC 6266 §4.3 has an ASCII ``filename``
    # stand in for ``filename*`` with the same extension; with another one,
    # a mail client may save the file under an extension rspamd did not
    # check. We serve it unnamed, or under the ``filename`` rspamd checked
    # rather than the Content-Type ``name`` (``dispositions.read``).
    names, extensions = _names_and_extensions(part)
    if len(names) > 1 or len(extensions) > 1:
        defects.append("ConflictingAttachmentNameDefect")
    if len(extensions) > 1:
        defects.append("ConflictingAttachmentExtensionDefect")


def _part_defects(part: Message) -> list[str]:
    """The defects of ``part`` itself, not of the parts in it: those of its
    structure, then the ambiguities found in it."""
    leaf = cast(_Part, part)
    if leaf.own_defects is None:
        leaf.own_defects = list(leaf.structure_defects)
        _collect_ambiguity_defects(part, leaf.own_defects)
    return leaf.own_defects


def _names_and_extensions(part: Message) -> tuple[set[str], set[str]]:
    """Every name some reader may pick for ``part``, and their extensions
    once sanitized (``""`` for a name without one)."""
    names = dispositions.names(
        _disposition_fields(cast(_Part, part)), _type_fields(cast(_Part, part))
    )
    extensions = {
        os.path.splitext(sanitize_filename(name) or "")[1].lower() for name in names
    }
    return names, extensions


def _part_type(part: Message) -> str:
    """The ``type/subtype`` of a part, lowercased: its default type without
    a ``Content-Type`` (RFC 2045 §5.2, RFC 2046 §5.1.5), and
    ``application/octet-stream`` when it does not read (``_content_type``).
    """
    media = cast(_Part, part).media
    if media is None:
        return part.get_default_type()
    return f"{media.type}/{media.subtype}"


# lua_magic's text_part_heuristic (heuristics.lua): the weight of each HTML
# pattern, counted once per occurrence in the first 4096 bytes of a part.
# From 40, rspamd parses text/plain as HTML.
_HTML_PATTERNS = [
    (re.compile(rb"(?i)<html[\s>]"), 32),
    (re.compile(rb"(?i)<script\b"), 20),
    (re.compile(rb'<script\s+type="text/javascript">'), 31),
    (re.compile(rb"(?i)<!DOCTYPE HTML\b"), 33),
    (re.compile(rb"(?i)<body\b"), 20),
    (re.compile(rb"(?i)<table\b"), 20),
    (re.compile(rb"(?i)<a\s"), 10),
    (re.compile(rb"(?i)<p\b"), 10),
    (re.compile(rb"(?i)<div\b"), 10),
    (re.compile(rb"(?i)<span\b"), 10),
]
_HTML_SPAN = 4096
_HTML_WEIGHT = 40


def _read_as_other_type(part: _Part, part_type: str, body: bytes | None) -> str | None:
    """The defect of a leaf rspamd 4.3.4 reads as another type than the one
    shown (lua_magic's ``detect_mime_part``), or None:

    - a part named ``*.eml`` (other than message/rfc822) is parsed as a
      message: an HTML one is then read as text without its links;
    - text/plain named ``*.htm(l)``, or starting with enough HTML markup, is
      parsed as HTML: the text of its comments and attributes is not
      read;
    - text/plain or text/html named with another extension than txt,
      htm or html, or with a name not read here, is a file: rspamd reads no
      text in a part named as the format it starts with (``%PDF-``,
      ``BEGIN:VCALENDAR``...), nor in one named ``*.zip`` where it finds an
      archive;
    - so is one holding a control byte: rspamd reads no text in binary
      data, nor in a part where it finds an archive (one starting with
      ``PK\\x03\\x04``, or with ``MZ`` and ending with a zip), and every
      archive holds one.

    It checks more than rspamd does (every name a reader may pick, any
    extension, any control byte), which only makes more parts files."""
    if part_type in {"message/rfc822", "message/global"}:
        return None
    if _named_as_message(part):
        return "PartNamedAsMessageDefect"
    if part_type not in {"text/plain", "text/html"}:
        return None
    extensions = {
        dispositions.checked_extension(name)
        for name in dispositions.names(_disposition_fields(part), _type_fields(part))
    }
    if extensions - {None, b"txt", b"htm", b"html"} or dispositions.has_unread_name(
        _disposition_fields(part), _type_fields(part)
    ):
        return "TextNamedAsFileDefect"
    if _is_binary(body or b""):
        return "BinaryTextDefect"
    if part_type != "text/plain":
        return None
    if extensions & {b"htm", b"html"}:
        return "PlainTextReadAsHtmlDefect"
    start = (body or b"")[:_HTML_SPAN]
    weight = sum(w * len(p.findall(start)) for p, w in _HTML_PATTERNS)
    return "PlainTextReadAsHtmlDefect" if weight >= _HTML_WEIGHT else None


def _named_as_message(part: _Part) -> bool:
    """Whether a name of ``part`` ends in ``.eml``, which rspamd parses as
    a message (lua_magic's ``detect_mime_part``)."""
    return any(
        dispositions.checked_extension(name) == b"eml"
        for name in dispositions.names(_disposition_fields(part), _type_fields(part))
    )


# rspamd's max_mime_parts and max_nested (mime_parser.c).
_THIRD_PARTY_MAX_PARTS = 10000
_THIRD_PARTY_MAX_NESTED = 64
# How many times it may parse the same content: once, then as other readers
# delimit it (max_extra_views).
_THIRD_PARTY_MAX_VIEWS = 17

_MIME_FIELD = re.compile(rb"(?i)content-")
# What makes a message of a part, and an encoding that hides its parts.
_NAMES_MESSAGE = re.compile(rb"(?i)message\s*[/(]|digest|\.eml|name\*|=\?")
_NAMES_ENCODING = re.compile(
    rb"(?i)content-transfer-encoding[ \t]*:(?![ \t]*(?:7bit|8bit|binary)[ \t]*[\r\n])"
)
# Header sections rspamd reads fields in that we do not.
_HEADER_READ_OTHERWISE = frozenset(
    {
        "FirstHeaderLineIsContinuationDefect",
        "LoneCarriageReturnInHeaderDefect",
        "TooManyHeaderFieldsDefect",
    }
)


class _Count:
    """What ``_count_parts`` may still count, decode, and read of
    ``Content-*`` values."""

    def __init__(self, parts: int, decoded: int, mime_header_bytes: int):
        self.parts = parts
        self.decoded = decoded
        self.mime_header_bytes = mime_header_bytes


def _third_party_limit_reached(message: _Part) -> bool:
    """Whether rspamd 4.3.4 may read ``_THIRD_PARTY_MAX_PARTS`` parts in
    ``message``, past which it reads none of the next ones, or mail-parser
    more header fields than it keeps (``_HeaderBudget``).

    rspamd parses the decoded body of a ``message/*`` part, or of one named
    ``*.eml``, as a message, and counts its parts with the others (the
    delivery reports it reads as text too: that only counts more). One
    not encoded is split in the body it is in, so nesting costs no new
    pass. One we do not decode (``_Part.undecodable``), damaged
    quoted-printable, decoding more than three times the size of
    ``message``, or ``Content-*`` values past what ``message`` left of
    ``max_mime_header_bytes``, counts as reaching the limit. Base64 shrinks
    by a quarter, so carried messages in base64 decode to less than that,
    however nested. What rspamd may split otherwise than we do counts for
    the most parts it can hold (``_most_parts``)."""
    tree = cast(_Tree, message.tree)
    left = _Count(_THIRD_PARTY_MAX_PARTS, 3 * len(tree.body), tree.mime_header_bytes)
    _count_parts(message, tree, left, 0, owned=False)
    return left.parts <= 0 or tree.headers.exceeded()


def _most_parts(tree: _Tree, start: int, end: int) -> int:
    """The most parts rspamd may read in ``tree.body[start:end]``, however
    it splits it. It may be a message, and so may each part in it: one
    starts at a "--" line, or is in a part with a ``Content-*`` field.
    ``_THIRD_PARTY_MAX_PARTS`` when it may hold an encoded message."""
    if tree.lines is None:
        tree.lines = multipart.Lines(tree.body)
    if tree.lines.overflow or (
        _NAMES_ENCODING.search(tree.body, start, end)
        and _NAMES_MESSAGE.search(tree.body, start, end)
    ):
        return _THIRD_PARTY_MAX_PARTS
    lines = tree.lines.count(start, end)
    fields = sum(1 for _ in _MIME_FIELD.finditer(tree.body, start, end))
    return 2 * (1 + lines + fields) * (_THIRD_PARTY_MAX_VIEWS if lines else 1)


def _split_otherwise(part: _Part, owned: bool) -> bool:
    """Whether rspamd may read parts in ``part`` that we do not. With
    ambiguous delimiters in the message shown (not ``owned``), none of its
    parts is shown: there is nothing to count."""
    return (
        part.parts_left_out
        or part.media is multipart.OPAQUE
        or (owned and "AmbiguousDelimiterDefect" in part.structure_defects)
    )


def _may_be_message(part: _Part) -> bool:
    """Whether rspamd may parse the leaf ``part`` as a message."""
    return (
        _part_type(part).startswith("message/")
        or _named_as_message(part)
        or dispositions.has_unread_name(_disposition_fields(part), _type_fields(part))
        or (
            part.media is multipart.OPAQUE
            and any("message" in value.lower() for value in _type_fields(part))
        )
    )


def _count_parts(
    part: _Part, tree: _Tree, left: _Count, depth: int, owned: bool
) -> None:
    """Count ``part``, and the parts rspamd reads in it, off ``left``. The
    body of a carried message is dropped once split when ``owned``: the
    tree is ours, not the one shown."""
    if depth > _THIRD_PARTY_MAX_NESTED or left.parts <= 0:
        return
    left.parts -= 1
    split_otherwise = _split_otherwise(part, owned)
    if split_otherwise:
        left.parts -= _most_parts(tree, *part.span)
        if part.is_multipart() or multipart.names_composite(tree.body, *part.span):
            tree.headers.count_unread(tree.body[slice(*part.span)])
    if part.is_multipart():
        if not split_otherwise:
            for child in cast(list[_Part], part.get_payload()):
                _count_parts(child, tree, left, depth + 1, owned)
        return
    if not _may_be_message(part):
        return
    if part.undecodable:
        # rspamd may decode it (uuencode, "base64;"): its parts are unknown.
        left.parts = 0
        return
    start, end = part.span
    decoded = None
    if part.transfer_encoding == "base64":
        decoded = multipart.decode_base64(part.raw_body)
        if decoded is None:
            # Decoders differ only in its last bytes, where rspamd may end
            # one more part.
            decoded = cast(bytes, multipart.decode_base64(part.raw_body, True))
            left.parts -= 1
    elif part.transfer_encoding == "quoted-printable":
        decoded = multipart.decode_quoted_printable(part.raw_body)
        if decoded is None:
            # Damaged, decoders read it each their own way.
            left.parts = 0
            return
    if decoded is not None:
        if len(decoded) > left.decoded:
            left.parts = 0
            return
        left.decoded -= len(decoded)
        tree = _Tree(decoded, tree.options, tree.headers)
        start, end = 0, len(decoded)
    if owned:
        part.raw_body = b""
        part.set_payload("")
    # The header section ends at the first empty line, at the latest.
    lf = tree.body.find(b"\n\n", start, end)
    cut = end if lf < 0 else lf + 2
    crlf = tree.body.find(b"\n\r\n", start, cut)
    cut = cut if crlf < 0 else crlf + 3
    fields, rest, defects = read_header_section(
        tree.body[start:cut], tree.options.max_header_fields
    )
    if not _HEADER_READ_OTHERWISE.isdisjoint(defects):
        left.parts -= _most_parts(tree, start, end)
        tree.headers.count_unread(tree.body[start:end])
        return
    if tree.lines is None:
        tree.lines = multipart.Lines(tree.body)
    inner = _part_with_fields(fields)
    inner.tree = _Tree(
        tree.body,
        replace(
            tree.options,
            max_mime_parts=left.parts,
            max_mime_nesting_depth=_THIRD_PARTY_MAX_NESTED - depth,
            max_mime_header_bytes=left.mime_header_bytes,
        ),
        tree.headers,
    )
    inner.tree.lines = tree.lines
    is_read = inner.tree.may_read(fields, cut - len(rest) - start)
    if is_read:
        _fill(inner, inner.tree, cut - len(rest), end, 0)
    left.mime_header_bytes = inner.tree.mime_header_bytes
    if not is_read or left.mime_header_bytes < 0:
        # The parts of what was not read are unknown.
        left.parts = 0
        return
    _count_parts(inner, inner.tree, left, depth + 1, owned=True)


# rspamd_mime_part_data_is_binary: the controls other than tab, the line
# breaks, and ESC, SO and SI, which ISO-2022 charsets use.
_BINARY_BYTES = bytes([*range(0x09), *range(0x10, 0x1B), *range(0x1C, 0x20), 0x7F])


def _is_binary(data: bytes) -> bool:
    return len(data.translate(None, _BINARY_BYTES)) < len(data)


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


def _decoded_part_body(part: Message) -> bytes | None:
    """The body of the leaf part ``part``, decoded, or None when readers
    may read it otherwise: ``_Part.undecodable``, or damaged
    encoded data, which rspamd decodes anyway (``inv=\\rJUNK\\noice`` is
    ``invJUNK\\noice`` to it, ``invoice`` to the stdlib, and its raw form
    shows words it does not see).
    """
    leaf = cast(_Part, part)
    if leaf.undecodable:
        return None
    if leaf.transfer_encoding == "base64":
        return multipart.decode_base64(leaf.raw_body)
    if leaf.transfer_encoding == "quoted-printable":
        return multipart.decode_quoted_printable(leaf.raw_body)
    return leaf.raw_body


def _get_part_info(part: Message, options: ParseOptions) -> dict[str, Any]:
    """
    Extract relevant information from a MIME part for classification.

    Args:
        part: A stdlib ``email.message.Message`` part
        options: The parse options

    Returns:
        Dictionary with type, disposition, name, body, content_id, part_id
    """
    part_type = _part_type(part)
    media = cast(_Part, part).media

    # Named as rspamd names it (``dispositions.read``), so the extension
    # served is the one it checked.
    read = _disposition(cast(_Part, part))
    filename = dispositions.served_name(read.filename) if read.filename else None
    disposition = read.type

    # Content-ID per RFC 8621 §4.1.4: "CFWS and surrounding angle
    # brackets are removed". ``.strip("<>")`` alone would (a) strip
    # ALL leading/trailing < / > rather than a single outer pair and
    # (b) ignore inline ``(comment)`` blocks. Use the shared CFWS
    # helper, then peel a single outer angle-bracket pair.
    content_id_header = part.get("Content-ID")
    content_id: str | None = None
    if content_id_header:
        cleaned = _strip_cfws(_strip_nul_bytes(str(content_id_header)))
        if cleaned.startswith("<") and cleaned.endswith(">") and len(cleaned) >= 2:
            cleaned = cleaned[1:-1].strip()
        content_id = cleaned or None

    # Body bytes, None for a multipart part. One readers may read otherwise
    # is withheld: no text, an empty attachment.
    body = None if part.is_multipart() else _decoded_part_body(part)
    withheld = body is None and not part.is_multipart()
    read_as = (
        None
        if part.is_multipart()
        else _read_as_other_type(cast(_Part, part), part_type, body)
    )
    defects = _part_defects(part) + ([read_as] if read_as else [])

    # The label the text is read with, None when there is no reading it.
    charset_label = multipart.charset_param(media) if media else ""
    charset = charset_label.lower() if charset_label else None

    # Per-part Content-Language (RFC 3282) — comma-separated tag list.
    # Per RFC 8621 §4.1.4 the JMAP shape is ``String[] | null``.
    language_header = part.get("Content-Language")
    language: list[str] | None = None
    if language_header:
        language = [
            tag.strip()
            for tag in _strip_nul_bytes(str(language_header)).split(",")
            if tag.strip()
        ] or None

    # Per-part Content-Location (RFC 2557). String | null per spec.
    location_header = part.get("Content-Location")
    location = _strip_nul_bytes(str(location_header or "")).strip() or None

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
        "named": read.named,
        "body": b"" if withheld else body,
        "withheld": withheld,
        "read_as": read_as,
        "defects": defects,
        "charset": charset,
        "charset_label": charset_label,
        "content_id": content_id,
        "language": language,
        "location": location,
        "part_headers": part_headers,
        "part_id": "",
    }


def _body_text(
    body: bytes, label: str | None, fallback: str | None
) -> tuple[str, str | None]:
    """The text of a text part, and the defect of its charset, if any.

    In ``charsets.UTF8`` (no charset, US-ASCII, UTF-8, ``unknown-8bit``...),
    the text is UTF-8; when it is not valid UTF-8, it is read in codec
    ``fallback`` (``ParseOptions.fallback_charset``). Without one, its charset
    is not guessed, as a stock rspamd does, and no text is
    shown. Neither is it for a charset label that is not read here
    (``label`` None or not in ``charsets.CHARSETS``), or text
    ``charsets.decode`` does not show.
    """
    codec = None if label is None else charsets.codec(label)
    if codec is None:
        return "", "UnknownCharsetDefect"
    if codec == charsets.UTF8:
        try:
            return body.decode("utf-8"), None
        except UnicodeDecodeError:
            if fallback is None:
                return "", "FallbackCharsetDefect"
            return charsets.decode(body, fallback) or "", "FallbackCharsetDefect"
    text = charsets.decode(body, codec)
    return ("", "InvalidIso2022JpDefect") if text is None else (text, None)


def _part_ext(defects: list[str]) -> EmailBodyPartExt | None:
    """A part's ``_ext``, None without defects."""
    return {"defects": list(defects)} if defects else None


def _build_body_part_dict(
    part_info: dict[str, Any], options: ParseOptions, counter: dict[str, Any]
) -> EmailBodyPart:
    """Build a JMAP ``EmailBodyPart`` for textBody/htmlBody arrays.

    When the body is withheld (``_decoded_part_body``) or its charset does
    not read it (``_body_text``), ``counter["encoding_problems"]`` records
    it for ``bodyValues[partId].isEncodingProblem``, and the charset's
    defect goes to ``counter["defects"]``.

    Per RFC 8621 §4.1.4: ``partId``, ``size``, ``name``, ``type``,
    ``charset``, ``disposition``, ``cid`` are first-class fields. We
    additionally inline ``content`` (the decoded body) for ergonomic
    direct access; the ``body_values=True`` opt-in strips it back out.
    """
    body = part_info["body"]
    part_type = part_info["type"]

    encoding_problem = part_info["withheld"]
    defects = part_info["defects"]
    # Binary types (images, audio, video): base64-encode for JSON transport.
    if _is_inline_media_type(part_type):
        content = base64.b64encode(body).decode("ascii")
    elif encoding_problem:
        content = ""
    else:
        content, text_defect = _body_text(
            body, part_info.get("charset_label"), options.fallback_codec
        )
        if text_defect:
            encoding_problem = True
            defects = [*defects, text_defect]
            counter.setdefault("defects", set()).add(text_defect)
    if encoding_problem:
        counter.setdefault("encoding_problems", {})[part_info["part_id"]] = True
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
        # Marked, not dropped: rspamd keeps them, so ``c\0l\0i\0c\0k``
        # (UTF-16 labelled UTF-8) holds no word or link for its rules.
        content=content.replace("\x00", "\N{REPLACEMENT CHARACTER}"),
    )
    if encoding_problem:
        part["isEncodingProblem"] = True
    if ext := _part_ext(defects):
        part["_ext"] = ext
    return part


def _build_attachment_from_part_info(
    part_info: dict[str, Any], disposition_override: str = "attachment"
) -> EmailBodyPart:
    """Build a JMAP ``EmailBodyPart`` for the attachments array."""
    disposition = part_info["disposition"] or disposition_override
    # JMAP spec: ``name`` is ``String | null``. We don't substitute
    # ``"unnamed"`` here: a downstream consumer wanting a default can
    # synthesize one. The name is already sanitized (``_get_part_info``).
    body_bytes = part_info["body"] or b""
    part: EmailBodyPart = {
        "partId": part_info["part_id"],
        "blobId": None,
        "type": part_info["type"],
        "size": len(body_bytes),
        "name": part_info["name"],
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
    if part_info["withheld"]:
        part["isEncodingProblem"] = True
    if ext := _part_ext(part_info["defects"]):
        part["_ext"] = ext
    return part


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

    info = _get_part_info(part, options)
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
    if ext := _part_ext(info["defects"]):
        node["_ext"] = ext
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
        part_info = _get_part_info(part, options)
        # Multipart containers don't get a partId in our flattened
        # output (they have no body content). Leaf parts get a stable
        # incrementing ID.
        read_as = part_info["read_as"]
        if not is_multipart:
            counter["next_part_id"] += 1
            part_info["part_id"] = str(counter["next_part_id"])
            if read_as:
                # Shown as a file, not as the text rspamd did not read.
                counter.setdefault("defects", set()).add(read_as)

        # Determine if this is an inline body part (not attachment)
        # Per JMAP spec: disposition != "attachment" AND
        # (type is text/plain OR text/html OR inline media) AND
        # (first part OR (not in related AND (is inline media OR no filename)))
        is_inline = (
            part_info["disposition"] != "attachment"
            and not read_as
            and (
                part_type in {"text/plain", "text/html"}
                or _is_inline_media_type(part_type)
            )
            and (
                i == 0
                or (
                    multipart_type != "related"
                    and (_is_inline_media_type(part_type) or not part_info["named"])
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
                    sub_boundary[:100],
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
            if multipart_type == "alternative":
                # In direct alternative: route based on type only
                if part_type == "text/plain":
                    if text_body is not None:
                        text_body.append(
                            _build_body_part_dict(part_info, options, counter)
                        )
                elif part_type == "text/html":
                    if html_body is not None:
                        html_body.append(
                            _build_body_part_dict(part_info, options, counter)
                        )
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
                body_part = _build_body_part_dict(part_info, options, counter)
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
    defects.extend(sorted(counter.get("defects", ())))

    # Boundary-reuse defence (Mailsploit class): once any inner multipart
    # re-declares an ancestor's boundary, stdlib's split of the rest of
    # the tree is ambiguous — sibling parts at outer levels may actually
    # belong to the hidden inner subtree. We clear everything so strict
    # and lenient receivers agree on what the message carries (nothing).
    # Likewise when a reader could split the message at other lines
    # (``multipart.Split.ambiguous``).
    ambiguous = any(
        {"AmbiguousDelimiterDefect", "BoundaryReuseAmbiguousStructure"}
        & set(cast(_Part, part).structure_defects)
        for part in message.walk()
    )
    if counter.get("ambiguous_structure") or ambiguous:
        if counter.get("ambiguous_structure"):
            defects.append("BoundaryReuseAmbiguousStructure")
        return {
            "textBody": [],
            "htmlBody": [],
            "attachments": [],
            "encoding_problems": {},
            "withheld": True,
        }

    result["encoding_problems"] = counter.get("encoding_problems") or {}
    return result


# ────────────────────────────────────────────────────────────────────
# JMAP shape helpers (RFC 8621 §4.1.2 — typed header projections)
# ────────────────────────────────────────────────────────────────────


def _jmap_addresses(pairs: list[tuple[str, str]]) -> list[EmailAddress]:
    """Convert a list of ``(name, addr)`` tuples to JMAP ``EmailAddress[]``.

    Per RFC 8621 §4.1.2.3, ``EmailAddress = {name: String|null, email: String}``.
    """
    return [{"name": name or None, "email": addr} for name, addr in pairs]


# RFC 5322 §2.1.1 caps a line at 998 octets (RFC 6532 §3.4) and a msg-id
# cannot be folded, so no conforming writer sends a longer one. Counted in
# characters, a stored id could exceed the 2704-byte btree index row of
# PostgreSQL.
_MAX_MSG_ID_OCTETS = 998


def _jmap_message_ids(raw_header_value: str) -> list[str] | None:
    """Split a Message-ID / In-Reply-To / References header into ``String[]``.

    Per RFC 8621 §4.1.2.1, ``MessageIds = String[]`` where each string is
    the msg-id with surrounding ``<>`` AND surrounding CFWS removed.
    Comments may appear between ids (``<id1@x> (forwarded) <id2@x>``),
    so we strip CFWS via :func:`_strip_cfws` before splitting on
    whitespace. An id longer than ``_MAX_MSG_ID_OCTETS`` in UTF-8 is dropped.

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
        if (
            stripped
            and len(stripped.encode("utf-8", "surrogatepass")) <= _MAX_MSG_ID_OCTETS
        ):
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
    """Return the JMAP ``subject`` field: one line of NFC-normalized text
    (``_one_line``) without bidi controls (``_SUBJECT_STRIPPED_TABLE``).
    Its other controls are "?" already (``decode_rfc2047_header``).
    ``None`` when the Subject header was absent (preserves the spec's
    null-vs-empty distinction)."""
    if raw_value is None:
        return None
    return _nfc(_one_line(raw_value).translate(_SUBJECT_STRIPPED_TABLE))


def _jmap_headers(raw_headers: list[tuple[str, str, str]]) -> list[dict[str, str]]:
    """Build the JMAP ``headers`` field: ``EmailHeader[]`` in document order.

    Per RFC 8621 §4.1.1 + §4.1.2 Raw form: ``EmailHeader = {name: String,
    value: String}`` where ``name`` preserves the wire case and ``value``
    is the **raw** header octets, folds kept: surrogate-repaired, NULs
    dropped, the white space after the colon removed, NOT RFC 2047-
    decoded. Consumers needing decoded text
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
    ``isEncodingProblem`` is set when the body is not shown or its charset
    does not read it (``_build_body_part_dict``); the producer records
    that signal in ``encoding_problems`` keyed by ``partId``.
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
        the RFC 8621 wire shape: ``ext["defects"]`` (defect names),
        ``ext["withheld"]`` (parts left out of the body projections) and
        ``ext["resent"]`` (Resent-* typed projection, present only when
        the wire actually carries any Resent-* header). Set ``True`` to
        read them.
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
        property table). ``None`` for empty or non-bytes input, a header
        field or section over ``options``' caps (WARNING), or an
        unexpected error (ERROR, with its traceback). An error in the
        body walk is ``BodyStructureWalkError`` instead.

        Recoverable damage (a salvageable malformed header, an unknown
        encoding, etc.) does **not** trigger ``None``: it surfaces in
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

    Two header views are computed in lockstep during the parse walk:
    - ``decoded_by_name`` — ``dict[str, list[str]]`` keyed by lowercase
      header name. Every occurrence of every header in document order;
      scalar JMAP fields read ``[0]`` (first wins on duplication,
      matching stdlib ``email.message.Message[name]``).
    - ``wire_headers`` — every header in document order as
      ``(wire_case_name, decoded_value, raw_value)``; surfaced as
      ``parsed["headers"]`` (a JMAP ``EmailHeader[]``).

    Args:
        raw_email_bytes: Raw email data as bytes.

    Returns:
        Dict of parsed fields, or ``None`` on fundamental parse failure
        (logged, see ``parse_email``). Never raises.
    """
    if not raw_email_bytes or not isinstance(raw_email_bytes, bytes):
        logger.warning(
            "parse_email: empty or non-bytes input (type=%s); returning None",
            type(raw_email_bytes).__name__,
        )
        return None

    try:
        message, section_defects = _read_message(raw_email_bytes, options)
        if "TooManyHeaderFieldsDefect" in section_defects:
            logger.warning(
                "parse_email: more than %d header fields; returning None",
                options.max_header_fields,
            )
            return None
        if "MimeHeaderLimitDefect" in section_defects:
            logger.warning(
                "parse_email: Content-* headers exceed %d bytes, or the header"
                " section what mail-parser keeps of it; returning None",
                options.max_mime_header_bytes,
            )
            return None

        # Extract all headers, normalizing keys to lowercase. We use
        # ``raw_items()`` rather than ``items()`` to get the *raw*
        # string stored (non-ASCII bytes escaped via ``surrogateescape``,
        # see ``header_section.stored_field``). The public
        # items() view wraps each value in a ``Header`` object whose
        # str() collapses lone surrogates to U+FFFD, irreversibly
        # destroying non-ASCII content (e.g. UTF-8 X-Gmail-Labels).
        # See ``_repair_surrogate_escaped`` for the recovery path.
        # Lowercase-keyed map of every occurrence of every header, in
        # document order. Scalar JMAP fields take ``[0]`` (first wins,
        # matching stdlib ``email.message.Message[name]`` semantics).
        decoded_by_name: dict[str, list[str]] = defaultdict(list)
        # First-occurrence raw value per header name (as on the wire, not
        # RFC 2047 decoded), or for To, Cc and Bcc every occurrence
        # (``_parse_address_fields``). Used by ``parse_address`` /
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

        for k, v in message.raw_items():
            wire_value = str(v)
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
            # would let it past a cap named for bytes. Counted before a byte
            # that is not UTF-8 becomes a 3-octet U+FFFD.
            #
            # Destination lists are cut at their last address before
            # ``max_address_list_bytes`` instead, which manufactures no
            # address: a message to thousands of named recipients is mail.
            if (
                k.lower() not in _MERGED_ADDRESS_FIELDS
                and len(_octets(wire_value)) > options.max_header_value_bytes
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
            wire_value = _strip_nul_bytes(wire_value)
            raw_value = _repair_surrogate_escaped(wire_value)
            decoded_value = decode_rfc2047_header(raw_value)
            key_lower = k.lower()
            wire_headers.append((k, decoded_value, raw_value))

            decoded_by_name[key_lower].append(decoded_value)
            # Unrepaired: the address parser measures its budget in wire
            # octets, then repairs.
            if key_lower in _MERGED_ADDRESS_FIELDS or key_lower == "reply-to":
                raw_addr_headers.setdefault(key_lower, []).append(wire_value)
            else:
                raw_addr_headers.setdefault(key_lower, [wire_value])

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
            header-absent → None (RFC 8621 §4.1.3)."""
            if name not in decoded_by_name:
                return None
            # ``options`` carries ``max_address_list_bytes``, the bound on
            # a hostile list (Dovecot CVE-2024-23184 class).
            addresses, refused, truncated = _parse_address_fields(
                raw_addr_headers.get(name, []), options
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
        # RFC 5322 allows one Reply-To. Of several, rspamd reads the first,
        # other readers may take another: they are shown only when they
        # agree, else none is (a reply goes to the sender). Those written
        # otherwise are compared within ``max_address_list_bytes`` in all:
        # past it, they count as different.
        reply_tos = raw_addr_headers.get("reply-to", [])
        conflicting_reply_to = False
        if len(reply_tos) > 1:
            first, *others = dict.fromkeys(reply_tos)
            shown = _parse_address_fields([first], options)[0]
            conflicting_reply_to = bool(others) and (
                sum(len(_octets(value)) for value in (first, *others))
                > options.max_address_list_bytes
                or any(
                    _parse_address_fields([value], options)[0] != shown
                    for value in others
                )
            )
            jmap_reply_to = [] if conflicting_reply_to else _jmap_addresses(shown)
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

        # Defects collected from our recursive walks.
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
            tree = _build_body_structure(message, options)
            if tree is not None and body_parts.get("withheld"):
                # No part the body projections leave out.
                tree["subParts"] = []
            result["bodyStructure"] = tree

        # ─── Extensions (project-specific) ───
        if extensions:
            # The stdlib parses nothing, so it records no defect of its own.
            # ``walk`` recurses once per level, at most ``max_mime_nesting_depth``.
            defects.extend(section_defects)
            # Parts left out of the body projections, not only withheld.
            withheld = bool(body_parts.get("withheld")) or (
                "BodyStructureWalkError" in defects
            )
            for part in message.walk():
                defects.extend(_part_defects(part))
                withheld = withheld or part.parts_left_out
            if "MimePartLimitDefect" not in defects and _third_party_limit_reached(
                message
            ):
                defects.append("MimePartLimitDefect")
            _collect_message_ambiguity_defects(message, defects)

            ext: dict[str, Any] = {"defects": defects, "withheld": withheld}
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
            if conflicting_reply_to:
                defects.append("ConflictingReplyToDefect")
            result["_ext"] = ext

        return cast(JmapEmail, result)

    except Exception as e:
        logger.exception("parse_email: unexpected error (%s); returning None", e)
        return None
