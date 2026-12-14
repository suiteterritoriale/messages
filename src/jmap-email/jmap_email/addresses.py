"""Addr-spec validation and normalization.

One definition of an address for the parser, the composer and their
callers. A value the parser calls valid and the composer would mangle (or
the reverse) is the gap an injection lives in, so this module is the one
place that decides.

Normalization gives a lookup and comparison key, never a value to send:

- Local part: ASCII-lowercased. RFC 5321 §2.4 makes it case-sensitive,
  but every large provider folds it.
- Domain: case-insensitive per DNS. Lowercased, and IDNA-encoded (UTS 46,
  non-transitional) to its A-label when it carries non-ASCII.

Folding is restricted to ``A-Z``. Unicode ``str.lower()`` maps non-ASCII
code points onto ASCII (U+212A KELVIN SIGN gives ``k``), so a
Unicode-lowercased lookup lets ``nicK@example.com`` resolve to
``nick@example.com``: the Django CVE-2019-19844 account-takeover class.
"""

import string

import idna

# Characters the composer strips from every header value on the way out
# (``_sanitize_header_value``). Defined here because this predicate has to
# agree with it: a value carrying one of these is not usable as it stands,
# whatever its shape. TAB is absent deliberately — the composer keeps it,
# and the whitespace rule below rejects it inside an addr-spec anyway.
STRIPPED_HEADER_CHARS = frozenset(
    [chr(c) for c in range(0x00, 0x20) if c != 0x09]
    + ["\x7f", "\u0085", "\u2028", "\u2029"]
)


# RFC 5322 §3.2.3 ``specials``, minus ``.`` which is the dot-atom
# separator. Outside a quoted-string or a domain-literal each of these
# ends whatever token a reader is in the middle of: ``(`` opens a comment
# that runs to the closing paren, ``:`` opens a group, ``[`` opens a
# domain-literal, ``\\`` escapes the next character. A value carrying one
# is therefore not one mailbox to everybody — ``a(b@c.co, victim@x.co``
# reads as *zero* addresses to a comment-aware parser, and ``a:b@c.co``
# reads as the group ``a`` containing ``b@c.co``.
_SPECIALS = frozenset('()<>[]:;@\\,"')

# RFC 5322 §3.4.1 ``dtext``: printable ASCII inside a domain-literal,
# excluding the framing brackets and the escape. The comma and the
# parens are legal dtext but are excluded anyway: this predicate
# promises one mailbox *to everybody*, and a lenient reader that does
# not track literal brackets cuts a mailbox-list at every comma and
# opens a comment at every ``(`` — ``email.utils.getaddresses``
# recovers **zero** mailboxes from ``x@[a,b], victim@x.co`` and from
# ``x@[a(b], victim@x.co`` alike, the exact reader disagreement
# described above.
_DTEXT_EXCLUDED = frozenset("[]\\,()")


def _is_valid_domain(domain: str) -> bool:
    """Return ``True`` when *domain* is a dot-atom or a domain-literal."""
    if domain.startswith("[") and domain.endswith("]") and len(domain) >= 2:
        inner = domain[1:-1]
        return not any(c.isspace() or c in _DTEXT_EXCLUDED for c in inner)
    return not any(c.isspace() or c in _SPECIALS for c in domain)


def is_valid_addr_spec(addr: str | None) -> bool:
    """Return ``True`` when *addr* is a single, well-formed addr-spec.

    RFC 5322 §3.4.1: ``local-part "@" domain``. The check that matters
    here is that it is **one** mailbox — an ``email`` value carrying a
    comma is two addresses, and a mailbox-list is built by joining on
    commas, so letting one through turns a single recipient into two.
    Whitespace is rejected for the same reason (a space separates a
    display name from an angle-addr), as are ``<>;`` and an empty
    local-part or domain.

    A quoted-string local-part (RFC 5322 §3.4.1 permits
    ``"john doe"@example.com``) may contain those characters, since the
    quoting is what keeps it one mailbox. Non-ASCII is accepted
    throughout: RFC 6531 addresses are valid and this is not the place
    to relitigate that.

    ``True`` means usable **as it stands**, so a value carrying a
    character the composer would strip on the way out — a line
    terminator, a control character — is rejected rather than reported
    valid and silently cleaned later. Same rule as
    :func:`jmap_email.is_valid_msg_id`: the caller keeps the raw string
    it validated, and may write it somewhere other than
    :func:`compose_email`.
    """
    if not addr or "@" not in addr:
        return False
    if any(c in STRIPPED_HEADER_CHARS for c in addr):
        return False
    # RFC 2047 §5 forbids an encoded-word in an addr-spec, and a broken one
    # folded across a line (gh-114906) leaves residue such as
    # ``_leak@evil.com?=``. The parser refuses these, so nothing composes one.
    if "=?" in addr or "?=" in addr:
        return False
    local, _, domain = addr.rpartition("@")
    if not local or not domain:
        return False
    if not _is_valid_domain(domain):
        return False
    if len(local) >= 2 and local.startswith('"') and local.endswith('"'):
        return _is_terminated_quoted_string(local)
    return not any(c.isspace() or c in _SPECIALS for c in local)


def _is_terminated_quoted_string(local: str) -> bool:
    """Return ``True`` when *local* is one complete quoted-string.

    RFC 5322 §3.2.4: ``DQUOTE *(qtext / quoted-pair) DQUOTE``, where a
    quoted-pair is a backslash plus exactly one character. Escapes must
    be walked left to right — stripping ``\\\\`` and ``\\"`` pairs and
    checking for a leftover quote is not equivalent, because it accepts a
    local-part ending in a lone backslash: in ``"a\\"`` that backslash
    escapes the *closing* DQUOTE, so the string never terminates.

    Termination matters because the value is emitted into a header
    verbatim. An unterminated quoted string keeps quoting whatever
    follows it, so in a mailbox-list it swallows the comma before the
    next recipient — and a reader that ends the string elsewhere than we
    did counts a different number of mailboxes. That is the parser
    disagreement the rest of this library exists to avoid.
    """
    interior = local[1:-1]
    index = 0
    while index < len(interior):
        char = interior[index]
        if char == "\\":
            # A quoted-pair needs a character to escape. A backslash in
            # final position has none left but the closing DQUOTE.
            if index + 1 >= len(interior):
                return False
            index += 2
            continue
        if char == '"':
            # An unescaped quote ends the string early, and everything
            # after it is outside the quoting that made this one mailbox.
            return False
        index += 1
    return True


_ASCII_LOWER = str.maketrans(string.ascii_uppercase, string.ascii_lowercase)


def ascii_lower(value: str) -> str:
    """Lowercase ``A-Z``, leaving every other code point untouched."""
    return value.translate(_ASCII_LOWER)


def _idna_encode_domain(domain: str) -> str | None:
    """Return the A-label form of *domain*, or None when it has none.

    The ``idna`` package (UTS 46, non-transitional), not the stdlib codec:
    IDNA2003 folds ``faß.de`` into ``fass.de``, a different registrable
    domain since 2010. None for a label over 63 octets, an empty label, a
    code point IDNA2008 disallows.
    """
    try:
        return idna.encode(domain, uts46=True).decode("ascii")
    except idna.IDNAError:
        return None


def normalize_domain(domain: str) -> str:
    """Return the lookup form of *domain*: lowercase, A-label.

    IDNA is only attempted for a non-ASCII domain, so an ASCII value that
    ``idna`` would refuse (an underscore label, a bare hostname) is kept.
    A non-ASCII domain with no A-label is returned as it is and matches
    nothing.
    """
    domain = ascii_lower(domain.strip())
    if domain.isascii():
        return domain
    return _idna_encode_domain(domain) or domain


def normalize_address(address: str) -> str:
    """Return the lookup and comparison form of an address.

    A value with no ``@`` is only ASCII-lowercased: refusing it is the
    caller's job.
    """
    address = address.strip()
    local_part, separator, domain = address.rpartition("@")
    if not separator:
        return ascii_lower(address)
    return f"{ascii_lower(local_part)}@{normalize_domain(domain)}"
