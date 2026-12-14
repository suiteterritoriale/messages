"""The top-level header section, read as DKIM verifiers read it.

Python's email parser is only handed a header section read here first, in a
form it reads the same way. It decides nothing about where a top-level field
starts or ends:

- Lines end at CRLF or LF. A lone CR is text, as for dkimpy and OpenDKIM.
- A field name may be followed by white space before its colon (RFC 5322
  §4.5.8 obsolete syntax, which receivers must still read).
- A line that is neither a field, a folded line nor an mbox ``From `` line
  ends the section and starts the body, as in Postfix and the stdlib.

The defects name the places where another reader takes the section
differently.
"""

import re

# RFC 5322 §3.6.8 ``field-name``, then the §4.5.8 obsolete white space.
_FIELD_RE = re.compile(rb"([\x21-\x39\x3b-\x7e]+)[ \t]*:")
_LONE_CR_RE = re.compile(rb"\r(?!\n)")


def _split_line_end(line: bytes) -> tuple[bytes, bytes]:
    """``(content, line end)``: the line end is CRLF, LF or nothing."""
    if line.endswith(b"\r\n"):
        return line[:-2], b"\r\n"
    if line.endswith(b"\n"):
        return line[:-1], b"\n"
    return line, b""


def read_header_section(raw: bytes) -> tuple[bytes, bytes, list[str]]:
    """Return the header section of ``raw`` rewritten, the body, and the
    defects.

    Each field is written back as ``name:value``, the white space before
    the colon gone and each lone CR turned into a space, so the stdlib
    splits the section as it was read here. Skipped lines are left out.
    The body is unchanged.
    """
    out: list[bytes] = []
    defects: list[str] = []
    changed = False
    seen_field = False
    pos = 0
    size = len(raw)
    while pos < size:
        eol = raw.find(b"\n", pos)
        end = size if eol < 0 else eol + 1
        line = raw[pos:end]
        content, line_end = _split_line_end(line)
        if not content:
            out.append(line)
            pos = end
            break
        if b"\r" in content:
            # rspamd ends the line there, dkimpy does not.
            defects.append("LoneCarriageReturnInHeaderDefect")
            content = _LONE_CR_RE.sub(b" ", content)
            line = content + line_end
            changed = True
        if content[:1] in b" \t":
            if seen_field:
                out.append(line)
            else:
                # rspamd reads it as a field; the stdlib and dkimpy do not.
                defects.append("FirstHeaderLineIsContinuationDefect")
                changed = True
        elif (field := _FIELD_RE.match(content)) is not None:
            if field.end() != len(field.group(1)) + 1:
                # dkimpy refuses the field, and skips ``From :`` as an mbox
                # line: a signer would sign the message without it.
                defects.append("WhiteSpaceBeforeColonDefect")
            rewritten = field.group(1) + b":" + content[field.end() :] + line_end
            changed = changed or rewritten != line
            out.append(rewritten)
            seen_field = True
        elif content.startswith(b"From "):
            # An mbox envelope line: every reader skips it.
            if seen_field:
                defects.append("MisplacedEnvelopeHeaderDefect")
            changed = True
        else:
            defects.append("MissingHeaderBodySeparatorDefect")
            out.append(b"\r\n" if line_end != b"\n" else b"\n")
            changed = True
            break
        pos = end
    return b"".join(out) if changed else raw[:pos], raw[pos:], defects
