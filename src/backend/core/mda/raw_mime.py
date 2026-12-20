"""Removal of a sender's ``Return-Path`` from received bytes, byte for byte,
so that a DKIM signature over what is kept still verifies."""

import re

# A field name, then the colon (RFC 5322 §4.5 allows white space before it).
_FIELD = re.compile(rb"([\x21-\x39\x3b-\x7e]+)[ \t]*:")


def remove_return_path(raw_email: bytes) -> bytes:
    """Remove the ``Return-Path`` fields of ``raw_email``, their folded lines
    included: only the delivering MTA writes one (RFC 5321 §4.4), and Postfix
    and Exim remove a sender's.

    Only from a header section that ends at CRLF CRLF with no bare LF, up to
    its first line that is no field, where the parser ends it. A field read
    otherwise stays, and two Return-Path fields are refused
    (``header_refusal``): no line of the body is ever removed.

    Returns the input unchanged when nothing is removed.
    """
    end = raw_email.find(b"\r\n\r\n")
    head = raw_email[:end]
    if end < 0 or b"\n" in head.replace(b"\r\n", b""):
        return raw_email
    lines = head.split(b"\r\n")
    kept: list[bytes] = []
    dropping = False
    for index, line in enumerate(lines):
        if line[:1] in (b" ", b"\t"):
            if not dropping:
                kept.append(line)
            continue
        field = _FIELD.match(line)
        if field is None:
            kept.extend(lines[index:])
            break
        dropping = field[1].lower() == b"return-path"
        if not dropping:
            kept.append(line)
    if len(kept) == len(lines):
        return raw_email
    return b"".join(line + b"\r\n" for line in kept) + raw_email[end + 2 :]
