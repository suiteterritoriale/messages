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
# pieces differently. Readers also differ on a boundary that ends in a space
# or "--", or holds a quote, a backslash, a ";" or a non-ASCII character, and
# on delimiter lines in another case, after the closing one or after a lone
# CR, and on a nested multipart that reuses an enclosing boundary. jmap_email
# shows none of these messages.
_BOUNDARY_DETAILS = {
    "NoBoundaryInMultipartDefect": "A multipart has no boundary",
    "EncodedWordInBoundaryDefect": "A boundary holds an encoded word",
    "Rfc2231BoundaryDefect": "A boundary is written in RFC 2231 form",
    "InvalidBoundaryDefect": "A boundary is not one readers agree on",
    "AmbiguousDelimiterDefect": "A delimiter line may be read otherwise",
    "BoundaryReuseAmbiguousStructure": "A nested multipart reuses a boundary",
}
# A multipart of a stored message shown without its parts.
WITHHELD_STRUCTURE_DEFECTS = frozenset(_BOUNDARY_DETAILS)

# A NUL ends a value or a field name for some readers and not for others
# (Inbox Invasion, CCS '24). An attachment named with two extensions is
# checked by rspamd under one and saved by the user under the other.
_AMBIGUOUS_MIME_DETAILS = {
    "NulInHeaderDefect": "A MIME header holds a NUL",
    "ConflictingAttachmentExtensionDefect": (
        "An attachment is named with two different extensions"
    ),
}

# rspamd reads the From domain of ``ceo@bank .test`` as ``bank .test``, whose
# DMARC check cannot fail, where the reader is shown ``bank.test``. RFC 5322
# §4 forbids sending this obsolete syntax, and RFC 9989 §4.4 leaves DMARC
# undefined for a malformed From. With more than one address in From
# (``ceo@bank.test, <>`` included), rspamd checks no DMARC at all, the
# bypass RFC 9989 §11.5 describes.
_FROM_DETAILS = {
    "MalformedFromAddressDefect": "The From domain is not in its current form",
    "MultipleFromAddressesDefect": "The From field holds more than one address",
}

# Read as one list by rspamd and jmap_email (RFC 5322 §4.5.3), and written
# repeated by some mailers (Gnus) and mailing lists.
_MERGED_ADDRESS_FIELDS = frozenset({"to", "cc", "bcc"})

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


def _defect_refusal(parsed_email, reason: str, details: dict[str, str]):
    defects = parsed_email.get("_ext", {}).get("defects", ())
    for defect, detail in details.items():
        if defect in defects:
            return {"reason": reason, "detail": detail}
    return None


def header_refusal(
    parsed_email, *, starts_folded: bool = False
) -> dict[str, str] | None:
    """Refuse inbound or submitted mail whose headers could be read in
    different ways. Returns ``{"reason", "detail"}``, or None.

    ``parsed_email`` comes from ``parse_email(..., extensions=True)``.

    Refused:

    - a header allowed once (From, Subject, ...) that is repeated, as Gmail
      does: a filter could check one From while the user is shown the
      other. Return-Path is one: only the delivering MTA writes it (RFC 5321
      §4.4), and inbound we strip the sender's before adding ours. To, Cc
      and Bcc are not (``_MERGED_ADDRESS_FIELDS``);
    - a malformed header section (``_MALFORMED_HEADER_SECTION_DETAILS``);
    - a From domain not in its current RFC 5322 form, with white space, a
      comment or a source route in it, a byte that is no UTF-8, or no
      IDNA form of its own; a From field with more than one address;
    - a multipart, at any depth, with an empty or no ``boundary``, one
      holding an encoded word, written in RFC 2231 form or readers do not
      agree on, or delimiter lines a reader may take otherwise;
    - a Content-Type, Content-Transfer-Encoding or boundary repeated with
      another value, at any depth;
    - a NUL in a MIME header, or an attachment named with two different
      extensions.

    ``starts_folded`` tells that the message starts with a folded line. The
    parser cannot see it inbound, as we add our headers on top: the line
    would become part of our Received header.
    """
    repeated = [
        name
        for name in repeated_once_only_headers(parsed_email)
        if name not in _MERGED_ADDRESS_FIELDS
    ]
    names = [header["name"].lower() for header in parsed_email.get("headers", [])]
    if names.count("return-path") > 1:
        repeated = sorted([*repeated, "return-path"])
    if repeated:
        return {
            "reason": "duplicate_headers",
            "detail": f"Headers allowed once are repeated: {', '.join(repeated)}",
        }
    if starts_folded:
        return {
            "reason": "malformed_headers",
            "detail": _MALFORMED_HEADER_SECTION_DETAILS[
                "FirstHeaderLineIsContinuationDefect"
            ],
        }
    return (
        _defect_refusal(
            parsed_email, "malformed_headers", _MALFORMED_HEADER_SECTION_DETAILS
        )
        or _defect_refusal(parsed_email, "malformed_headers", _FROM_DETAILS)
        or _defect_refusal(parsed_email, "malformed_headers", _BOUNDARY_DETAILS)
        or _defect_refusal(
            parsed_email, "duplicate_headers", _CONFLICTING_MIME_HEADER_DETAILS
        )
        or _defect_refusal(parsed_email, "malformed_headers", _AMBIGUOUS_MIME_DETAILS)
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
