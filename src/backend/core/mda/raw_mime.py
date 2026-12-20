"""Removal of a sender's ``Return-Path`` from received bytes, byte for byte,
so that a DKIM signature over what is kept still verifies."""

import re

# A field name, then the colon (RFC 5322 §4.5 allows white space before it).
_FIELD = re.compile(rb"([\x21-\x39\x3b-\x7e]+)[ \t]*:")


def remove_return_path(raw_email: bytes) -> bytes:
    """Remove the ``Return-Path`` fields of ``raw_email``, their folded lines
    included: only the delivering MTA writes one (RFC 5321 §4.4), and Postfix
    and Exim remove a sender's.

    The header section is read as ``jmap_email`` reads it: a lone CR is a
    space, an mbox ``From `` line is skipped, and an empty line or any other
    line that is no field ends it. Nothing is removed when a bare LF ends a
    line of it: a field read otherwise stays, and two Return-Path fields are
    refused (``header_refusal``). No line of the body is ever removed.

    Returns the input unchanged when nothing is removed.
    """
    parts: list[bytes] = []
    # Start of the bytes kept since the last removed line.
    start = pos = 0
    dropping = False
    while pos < len(raw_email):
        eol = raw_email.find(b"\r\n", pos)
        end = len(raw_email) if eol < 0 else eol + 2
        content = raw_email[pos:end].removesuffix(b"\r\n").replace(b"\r", b" ")
        if b"\n" in content:
            return raw_email
        if content[:1] in (b" ", b"\t"):
            drop = dropping
        elif (field := _FIELD.match(content)) is not None:
            drop = dropping = field[1].lower() == b"return-path"
        elif content.startswith(b"From "):
            # Folded lines after it still belong to the field before it.
            drop = False
        else:
            break
        if drop:
            parts.append(raw_email[start:pos])
            start = end
        pos = end
    if not parts:
        return raw_email
    parts.append(raw_email[start:])
    return b"".join(parts)
