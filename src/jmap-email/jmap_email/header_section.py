"""The top-level header section, read as DKIM verifiers read it.

Where a field starts and ends is decided here; Python's email package only
holds the fields read:

- Lines end at CRLF or LF. A lone CR is text, as for dkimpy and OpenDKIM.
- A field name may be followed by white space before its colon (RFC 5322
  §4.5 obsolete syntax, which receivers must still read).
- A line that is neither a field, a folded line nor an mbox ``From `` line
  ends the section and starts the body, as in Postfix and the stdlib.

The defects name the places where another reader takes the section
differently.
"""

import re

# RFC 5322 §3.6.8 ``field-name``, then the §4.5 obsolete white space.
_FIELD_RE = re.compile(rb"([\x21-\x39\x3b-\x7e]+)[ \t]*:")
_LONE_CR_RE = re.compile(rb"\r(?!\n)")


def _split_line_end(line: bytes) -> tuple[bytes, bytes]:
    """``(content, line end)``: the line end is CRLF, LF or nothing."""
    if line.endswith(b"\r\n"):
        return line[:-2], b"\r\n"
    if line.endswith(b"\n"):
        return line[:-1], b"\n"
    return line, b""


def stored_field(name: bytes, value: bytes) -> tuple[str, str]:
    """A field as the stdlib's parser stores it under compat32
    (``header_source_parse``): bytes past ASCII surrogate escaped, the
    folds of the value kept, its leading white space and final line break
    removed. ``value`` is what follows the colon, folded lines included."""
    text = value.decode("ascii", "surrogateescape")
    return name.decode("ascii"), text.lstrip(" \t\r\n").rstrip("\r\n")


def read_header_section(
    raw: bytes, max_fields: int | None = None
) -> tuple[list[tuple[str, str]], bytes, list[str]]:
    """Return the fields of the header section of ``raw`` (``stored_field``),
    the body, and the defects.

    A lone CR in a field is read as a space. Skipped lines are left out.
    The body is unchanged. Past ``max_fields`` fields, reading stops with
    ``TooManyHeaderFieldsDefect``.
    """
    # The name of each field, and the lines of its value.
    fields: list[tuple[bytes, list[bytes]]] = []
    defects: list[str] = []
    pos = 0
    size = len(raw)
    while pos < size:
        eol = raw.find(b"\n", pos)
        end = size if eol < 0 else eol + 1
        line = raw[pos:end]
        content, line_end = _split_line_end(line)
        if not content:
            pos = end
            break
        if b"\r" in content:
            # rspamd ends the line there, dkimpy does not.
            defects.append("LoneCarriageReturnInHeaderDefect")
            content = _LONE_CR_RE.sub(b" ", content)
            line = content + line_end
        if content[:1] in b" \t":
            if fields:
                fields[-1][1].append(line)
            else:
                # rspamd reads it as a field; the stdlib and dkimpy do not.
                defects.append("FirstHeaderLineIsContinuationDefect")
        elif (field := _FIELD_RE.match(content)) is not None:
            if max_fields is not None and len(fields) == max_fields:
                defects.append("TooManyHeaderFieldsDefect")
                break
            if field.end() != len(field.group(1)) + 1:
                # dkimpy refuses the field, and skips ``From :`` as an mbox
                # line: a signer would sign the message without it.
                defects.append("WhiteSpaceBeforeColonDefect")
            fields.append((field.group(1), [content[field.end() :] + line_end]))
        elif content.startswith(b"From "):
            # An mbox envelope line: every reader skips it.
            if fields:
                defects.append("MisplacedEnvelopeHeaderDefect")
        else:
            defects.append("MissingHeaderBodySeparatorDefect")
            break
        pos = end
    stored = [stored_field(name, b"".join(lines)) for name, lines in fields]
    # Each named once, however many lines have it.
    return stored, raw[pos:], list(dict.fromkeys(defects))
