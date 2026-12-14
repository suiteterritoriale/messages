"""Email address policy for the backend.

Validation and normalization live in ``jmap_email``, re-exported here so the
backend has one import for them. This module adds what only the backend
needs: splitting, the Django validator and the SMTP wire form.

- Addresses we own or look up (mailboxes, login identities, inbound
  recipients) are compared by :func:`normalize_address`.
- Addresses we merely carry (correspondents, MIME headers) keep the case they were
  typed or received in.
"""

import functools
import unicodedata

from django.core.exceptions import ValidationError
from django.utils.deconstruct import deconstructible

from jmap_email import (
    ascii_lower,
    is_valid_addr_spec,
    normalize_address,
    normalize_domain,
)
from publicsuffixlist import PublicSuffixList

__all__ = [
    "UNKNOWN_SENDER",
    "AddrSpecValidator",
    "address_domain",
    "address_local_part",
    "ascii_lower",
    "display_name",
    "envelope_address",
    "needs_smtputf8",
    "normalize_address",
    "normalize_domain",
    "organizational_domain",
    "split_address",
]

# Stands for a sender we could not read. ``.invalid`` is reserved by RFC 2606
# and never resolves, so this cannot be anybody's address, ours included.
UNKNOWN_SENDER = "unknown@sender.invalid"


def split_address(address: str) -> tuple[str, str] | None:
    """Split an addr-spec into ``(local_part, domain)``, or None if malformed.

    Splits on the last ``@``: a quoted local part may hold one, a domain
    cannot.
    """
    local_part, separator, domain = address.strip().rpartition("@")
    if not separator or not local_part or not domain:
        return None
    return local_part, domain


def address_local_part(address: str) -> str:
    """Return the local part of *address* as written, or ``""``.

    Fold it with :func:`ascii_lower` for a lookup key.
    """
    parts = split_address(address)
    return parts[0] if parts else ""


def address_domain(address: str) -> str:
    """Return the domain of *address* as written, or ``""``.

    Wrap it in :func:`normalize_domain` for a lookup key.
    """
    parts = split_address(address)
    return parts[1] if parts else ""


def display_name(name: str | None) -> str | None:
    """The name to show for a correspondent, or None to show its address instead.

    A name holding an "@" is never shown: ``"support@bank.test"
    <x@evil.test>`` must not read as support@bank.test. NFKC folds the
    full-width and small at signs (U+FF20, U+FE6B) onto "@". Same rule as
    ``MailHelper.displayName`` in the frontend, for what clients show as the
    backend sends it: push notifications and ``Thread.sender_names``.
    """
    trimmed = (name or "").strip()
    if not trimmed or "@" in unicodedata.normalize("NFKC", trimmed):
        return None
    return trimmed


def needs_smtputf8(address: str) -> bool:
    """True when *address* can only travel an RFC 6531 session.

    Only the local part matters: a non-ASCII domain has an A-label and
    downgrades cleanly, a non-ASCII local part has no ASCII form at all.
    """
    parts = split_address(address)
    return parts is not None and not parts[0].isascii()


@deconstructible
class AddrSpecValidator:
    """Validate a single RFC 5322 / RFC 6532 addr-spec.

    Replaces Django's ``validate_email`` for addresses we merely carry: that
    one rejects ``josé@`` yet accepts ``nicK@`` (its local-part pattern is
    ASCII compiled with IGNORECASE, which under Unicode matches anything
    case-folding into range). We accept the SMTPUTF8 sessions that carry
    such senders, so refusing them here would just discard the address.

    Still enforces what matters: exactly one mailbox (no comma, no unquoted
    whitespace) and no control characters, so a stored value cannot become
    two recipients when joined into a mailbox-list.
    """

    message = "Enter a valid email address."
    code = "invalid"

    def __call__(self, value):
        if not is_valid_addr_spec(value):
            raise ValidationError(self.message, code=self.code, params={"value": value})

    def __eq__(self, other):
        return isinstance(other, AddrSpecValidator)

    def __hash__(self):
        return hash(AddrSpecValidator)


def envelope_address(address: str) -> str | None:
    """Return the SMTP wire form of *address*, or None if it has none.

    The local part is kept exactly as supplied. Its case belongs to the
    destination host, and a non-ASCII one is left intact for an RFC 6531
    session: ask :func:`needs_smtputf8` whether the hop has to advertise
    the extension before sending this.

    Only the domain is rewritten, to a lowercase A-label. None means the
    address has no wire form at all (malformed, or a non-ASCII domain with
    no IDNA encoding), which is a permanent failure for that recipient.

    This is the last step before an address becomes a ``MAIL FROM`` /
    ``RCPT TO`` argument, so the full addr-spec is revalidated here even
    though every upstream model already does: a local part carrying CR/LF
    or a bare space has no wire form, and must not reach the socket.
    """
    address = address.strip()
    if not is_valid_addr_spec(address):
        return None
    parts = split_address(address)
    if parts is None:
        return None
    local_part, domain = parts
    domain = normalize_domain(domain)
    if not domain.isascii():
        return None
    return f"{local_part}@{domain}"


@functools.cache
def _public_suffix_list() -> PublicSuffixList:
    """The bundled PSL, parsed once per process.

    Built lazily: parsing the list costs memory a process that never
    evaluates alignment has no reason to pay.
    """
    return PublicSuffixList()


def organizational_domain(domain: str) -> str:
    """The registrable domain of *domain*, per the Public Suffix List.

    ``mail.example.co.uk`` -> ``example.co.uk``. This is the organizational
    domain relaxed DMARC alignment compares, so a subdomain signing for its
    parent counts as aligned.

    An approximation on purpose. RFC 9989 (May 2026, obsoleting RFC 7489)
    replaced the PSL with a DNS Tree Walk (4.10): the receiver queries up the
    hierarchy for a ``psd=`` tag rather than consulting a static list, so two
    receivers holding different PSL snapshots stop disagreeing about where an
    organization ends. The walk costs up to eight DNS lookups per message,
    which is why this stays on the list for now: it is the same basis rspamd
    uses, and native mode is a hint, not a policy engine.

    Falls back to the input when the PSL has no registrable domain for it: a
    bare public suffix, or a name under a suffix the bundled list predates.
    Falling back to the input rather than to the suffix is what keeps two
    unrelated names from collapsing onto a shared parent and comparing equal.

    Expects an already-normalized domain (lowercase A-label): the PSL is
    matched literally, so an uppercase or U-label form would miss.
    """
    return _public_suffix_list().privatesuffix(domain) or domain
