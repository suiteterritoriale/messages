"""Messages refused because their readers would each take them differently."""

from jmap_email import repeated_once_only_headers

# Top-level header sections that rspamd, dkimpy and jmap_email split
# differently. RFC 5322 allows neither a folded first line nor a line that is
# not a field. A lone CR is obsolete syntax in an unstructured field (RFC 5322
# §4.1), but no SMTP client may send one (RFC 5321 §2.3.8).
_MALFORMED_HEADER_SECTION_DETAILS = {
    "FirstHeaderLineIsContinuationDefect": "The message starts with a folded line",
    "MissingHeaderBodySeparatorDefect": "A header line is not a header field",
    "LoneCarriageReturnInHeaderDefect": "A header line holds a lone CR",
}

# RFC 2046 §5.1.1 requires a boundary on a multipart. Without one rspamd
# splits at the first delimiter line, where other readers show one text part
# or nothing. RFC 2047 §5 forbids an encoded word in a parameter, and rspamd
# decodes a damaged one otherwise than other readers. RFC 2231 allows a
# boundary with a charset or in pieces, but no mailer writes one of at most
# 70 ASCII characters that way, and readers apply the charset and join the
# pieces differently. Readers also differ on a boundary that ends in a space,
# or holds a quote, a backslash, a ";" or a non-ASCII character, and on
# delimiter lines in another case, after the closing one or after a lone CR,
# on a delimiter inside a line, and on a nested multipart that reuses an
# enclosing boundary. A multipart with no delimiter line, which RFC 2046
# §5.1.1 forbids, rspamd splits at the next line of its boundary anywhere
# in the message: another multipart's closing ``--Y--`` reads as a delimiter
# of ``Y--``. jmap_email shows that multipart without its parts, and for
# ambiguous delimiters and a reused boundary no part of the message.
_BOUNDARY_DETAILS = {
    "NoBoundaryInMultipartDefect": "A multipart has no boundary",
    "EncodedWordInBoundaryDefect": "A boundary holds an encoded word",
    "Rfc2231BoundaryDefect": "A boundary is written in RFC 2231 form",
    "InvalidBoundaryDefect": "A boundary is not one readers agree on",
    "AmbiguousDelimiterDefect": "A delimiter line may be read otherwise",
    "BoundaryReuseAmbiguousStructure": "A nested multipart reuses a boundary",
    # Last: the cases above may leave a multipart without delimiter lines.
    "StartBoundaryNotFoundDefect": "A multipart has no delimiter line",
}

# A NUL ends a value or a field name for some readers and not for others
# (Inbox Invasion, CCS '24). An attachment named with two extensions is not
# refused: it is served unnamed, or under a name with the extension rspamd
# checked (jmap_email's ``dispositions.read``).
_AMBIGUOUS_MIME_DETAILS = {
    "NulInHeaderDefect": "A MIME header holds a NUL",
}

# rspamd reads the From domain of ``ceo@bank .test`` as ``bank .test``, whose
# DMARC check cannot fail, where the reader is shown ``bank.test``. RFC 5322
# §4 forbids sending this obsolete syntax, and RFC 9989 §4.4 leaves DMARC
# undefined for a malformed From. ``<x;ceo@bank.test;`` is ``bank.test;``
# to it. With more than one address in From (``ceo@bank.test, <>``
# included), rspamd checks no DMARC at all, the bypass RFC 9989 §11.5
# describes.
_FROM_DETAILS = {
    "MalformedFromAddressDefect": "The From domain is not in its current form",
    "MultipleFromAddressesDefect": "The From field holds more than one address",
}

# RFC 2045 §3 allows one Content-Type and one Content-Transfer-Encoding per
# message or part; RFC 6838 §4.3 makes a repeated parameter an error.
_CONFLICTING_MIME_HEADER_DETAILS = {
    "ConflictingContentTypeDefect": "Content-Type headers differ",
    "ConflictingTransferEncodingDefect": "Content-Transfer-Encoding headers differ",
    "ConflictingBoundaryParameterDefect": "Boundary parameters differ",
}

_REPEATED_MIME_HEADER_DETAILS = {
    "DuplicateContentTypeDefect": "A Content-Type header is repeated",
    "DuplicateTransferEncodingDefect": "A Content-Transfer-Encoding header is repeated",
    "DuplicateBoundaryParameterDefect": "A boundary parameter is repeated",
}

# Parts past jmap_email's ``max_mime_nesting_depth`` or ``max_mime_parts``
# are not shown, nor those past its ``max_mime_header_bytes``; past rspamd's
# 10000 parts, carried messages included, the next ones were not scanned. No
# real mail comes near any of them. The first found is reported: headers too
# long can set ``MimePartLimitDefect`` too.
_MIME_LIMIT_DETAILS = {
    "MimeNestingLimitDefect": "Multiparts are nested too deep",
    "MimeHeaderLimitDefect": "The MIME headers are too long",
    "MimePartLimitDefect": "The message has too many MIME parts",
}

# A header allowed once, repeated: From, or any other.
_REPEATED_FIELD_DEFECTS = frozenset(
    {"DuplicateFromDefect", "DuplicateScalarHeaderDefect"}
)

# What ``header_refusal`` may refuse, each a jmap_email defect name.
REFUSABLE_DEFECTS = frozenset(
    {
        *_MALFORMED_HEADER_SECTION_DETAILS,
        *_BOUNDARY_DETAILS,
        *_AMBIGUOUS_MIME_DETAILS,
        *_FROM_DETAILS,
        *_CONFLICTING_MIME_HEADER_DETAILS,
        *_MIME_LIMIT_DETAILS,
        *_REPEATED_FIELD_DEFECTS,
    }
)


def distinct_field_values(parsed_email, name: str) -> set[str]:
    """The values of header field ``name`` (lowercase), white space runs
    made one space."""
    return {
        " ".join(str(header.get("value", "")).split())
        for header in parsed_email.get("headers", [])
        if str(header.get("name", "")).lower() == name
    }


def _defect_refusal(
    parsed_email,
    reason: str,
    details: dict[str, str],
    refused: frozenset[str] | None = None,
):
    defects = parsed_email.get("_ext", {}).get("defects", ())
    for defect, detail in details.items():
        if defect in defects and (refused is None or defect in refused):
            return {"reason": reason, "detail": detail}
    return None


def header_refusal(
    parsed_email,
    *,
    starts_folded: bool = False,
    accepted: frozenset[str] = frozenset(),
) -> dict[str, str] | None:
    """Refuse inbound or submitted mail whose headers or MIME structure
    could be read in different ways, or past jmap_email's MIME limits.
    Returns ``{"reason", "detail"}``, or None.

    ``parsed_email`` comes from ``parse_email(..., extensions=True)``.

    Refused:

    - a header allowed once (From, Subject, ...) that is repeated, as Gmail
      does: a filter could check one From while the user is shown the
      other. Return-Path is one: only the delivering MTA writes it (RFC 5321
      §4.4), and inbound we strip the sender's before adding ours. To, Cc,
      Bcc (read as one list) and Reply-To (shown only when they agree) are
      not;
    - a malformed header section (``_MALFORMED_HEADER_SECTION_DETAILS``);
    - a From domain not in its current RFC 5322 form, with white space, a
      comment or a source route in it, a byte that is no UTF-8, or no
      IDNA form of its own; a From field with more than one address;
    - a multipart, at any depth, with an empty or no ``boundary``, one
      holding an encoded word, written in RFC 2231 form or readers do not
      agree on, or delimiter lines a reader may take otherwise;
    - a Content-Type, Content-Transfer-Encoding or boundary repeated with
      another value, at any depth;
    - a NUL in a MIME header;
    - multiparts nested deeper, more parts, or longer MIME headers in the
      parts than jmap_email reads, or more parts than rspamd scans.

    Each is a defect of ``REFUSABLE_DEFECTS``, refused unless in
    ``accepted``; a repeated header is ``DuplicateFromDefect`` for From,
    ``DuplicateScalarHeaderDefect`` for any other.

    ``starts_folded`` tells that the message starts with a folded line. The
    parser cannot see it inbound, as we add our headers on top: the line
    would become part of our Received header.
    """
    refused = REFUSABLE_DEFECTS - accepted
    defects = refused.intersection(parsed_email.get("_ext", {}).get("defects", ()))
    repeated = [
        name
        for name in repeated_once_only_headers(parsed_email)
        if ("DuplicateFromDefect" if name == "from" else "DuplicateScalarHeaderDefect")
        in defects
    ]
    names = [header["name"].lower() for header in parsed_email.get("headers", [])]
    if names.count("return-path") > 1 and "DuplicateScalarHeaderDefect" in refused:
        repeated = sorted([*repeated, "return-path"])
    if repeated:
        return {
            "reason": "duplicate_headers",
            "detail": f"Headers allowed once are repeated: {', '.join(repeated)}",
        }
    if starts_folded and "FirstHeaderLineIsContinuationDefect" in refused:
        return {
            "reason": "malformed_headers",
            "detail": _MALFORMED_HEADER_SECTION_DETAILS[
                "FirstHeaderLineIsContinuationDefect"
            ],
        }
    return (
        _defect_refusal(
            parsed_email,
            "malformed_headers",
            _MALFORMED_HEADER_SECTION_DETAILS,
            refused,
        )
        or _defect_refusal(parsed_email, "malformed_headers", _FROM_DETAILS, refused)
        or _defect_refusal(
            parsed_email, "malformed_headers", _BOUNDARY_DETAILS, refused
        )
        or _defect_refusal(
            parsed_email,
            "duplicate_headers",
            _CONFLICTING_MIME_HEADER_DETAILS,
            refused,
        )
        or _defect_refusal(
            parsed_email, "malformed_headers", _AMBIGUOUS_MIME_DETAILS, refused
        )
        or _defect_refusal(parsed_email, "mime_limits", _MIME_LIMIT_DETAILS, refused)
    )


def mime_header_refusal(parsed_email) -> dict[str, str] | None:
    """Refuse a submitted message that repeats a Content-Type, a
    Content-Transfer-Encoding or a boundary parameter, even with the same
    value.

    Each receiver may pick a different one and so read a different body.
    Inbound mail is refused only when the values differ (``header_refusal``).
    """
    return _defect_refusal(
        parsed_email, "duplicate_headers", _REPEATED_MIME_HEADER_DETAILS
    )


def reply_to_refusal(parsed_email) -> dict[str, str] | None:
    """Refuse a submitted message whose Reply-To fields differ: each
    receiver may reply to another. Inbound, jmap_email shows none of them
    (``ConflictingReplyToDefect``)."""
    if len(distinct_field_values(parsed_email, "reply-to")) > 1:
        return {
            "reason": "duplicate_headers",
            "detail": "Reply-To headers differ",
        }
    return None


def signing_refusal(parsed_email) -> dict[str, str] | None:
    """Refuse a message to sign with white space before a field's colon.

    We read ``From : x`` as a From field, as receivers must (RFC 5322
    §4.5). dkimpy refuses such a field, and skips ``From : x`` as an mbox
    line: the message would go out unsigned, or signed without its From.
    """
    return _defect_refusal(
        parsed_email,
        "malformed_headers",
        {"WhiteSpaceBeforeColonDefect": "A header has white space before its colon"},
    )
