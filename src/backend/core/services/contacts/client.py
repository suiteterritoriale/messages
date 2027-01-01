"""Client of the external API of Contacts.

The calls of the user go with the access token of their session. Reports,
sent from a worker with no session, go through a Contacts channel, on behalf
of the user. Either way, Contacts answers with what this user sees there.
"""

import logging
from contextlib import contextmanager
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from django.conf import settings
from django.core.cache import cache

import requests

from core import models
from core.authentication.tokens import get_fresh_access_token
from core.mda.addresses import normalize_address

logger = logging.getLogger(__name__)

API_PATH = "/external_api/v1.0"
INDIVIDUAL = "individual"
ORG = "org"
GROUP = "group"
# The card kinds of the entries that hold an address of their own.
CONTACT_KINDS = (INDIVIDUAL, ORG)
UID_PREFIX = "urn:uuid:"
# The most members Contacts serves a page.
MEMBERS_PAGE_SIZE = 200

# Failures within the window that make Contacts be left alone for
# CONTACTS_UNAVAILABLE_COOLDOWN: one slow search is not an outage.
FAILURES_CACHE_KEY = "contacts:failures"
FAILURES_WINDOW = 30
FAILURES_THRESHOLD = 5
UNAVAILABLE_CACHE_KEY = "contacts:unavailable"
# Cards searched for the one holding an address: the address itself ranks
# them first, but other cards can hold it in a longer one.
LOOKUP_LIMIT = 10
# The people Contacts takes in one report from a channel.
MAX_REPORTED_PEOPLE = 500
# The dates Contacts takes in one call, all addresses together.
MAX_HISTORY_DATES = 10_000
# A report is sent from a worker: nobody waits for it, and Contacts records
# it under a lock of the user.
REPORT_TIMEOUT = 10
# The addresses sent in one history call, under the 500 that Contacts takes.
# Contacts records them one by one: on a slow server, 100 took up to 45 s.
MAX_HISTORY_ADDRESSES = 100
HISTORY_TIMEOUT = 60
# The code of the refusal of a user Contacts does not know.
UNKNOWN_USER = "unknown_user"
# The photos the browser loads as they are. Contacts serves the ones it
# stores over http in development.
PHOTO_SCHEMES = ("https", "http")


class ContactsUnavailableError(Exception):
    """Contacts cannot answer: off, unreachable, failing or refusing Messages."""


class ContactsRefusedError(ContactsUnavailableError):
    """Contacts refuses the token or the channel: trying again will not help."""


class ContactsUnknownUserError(ContactsRefusedError):
    """Contacts does not know the user, and the channel may not create them.

    The channel itself is fine: Contacts takes its calls for other users.
    """


class ContactsRequestError(Exception):
    """Contacts refused the request itself: a bad address, an unknown group."""

    def __init__(self, status_code, detail):
        super().__init__(f"Contacts refused the request (HTTP {status_code})")
        self.status_code = status_code
        self.detail = detail


def _vendor_property(card, name):
    """A vendor property of *card*, whatever domain prefixes it."""
    suffix = f":{name}"
    for key, value in card.items():
        if key.endswith(suffix):
            return value
    return None


def _is_collected(card):
    """Whether *card* is an address Contacts collected, not a contact."""
    return bool(_vendor_property(card, "isCollected"))


def _card_name(card, emails):
    """The name of *card*, or "" when it only repeats one of *emails*.

    Contacts names a person or an organization it has no name for after
    their first address. Such a name is no name: Messages would show it and
    send it as the one the user chose. The name of a group is always the one
    it was given.
    """
    name = (card.get("name") or {}).get("full") or ""
    if card.get("kind") != GROUP and any(
        models.Correspondent.is_name_made_up(name, email) for email in emails
    ):
        return ""
    return name


def _by_preference(entries):
    """*entries*, the preferred ones (lowest ``pref``) first.

    The others keep the order of the card.
    """
    return sorted(entries, key=lambda entry: entry.get("pref") or float("inf"))


def _card_emails(card):
    """Every address of *card*, once, the preferred ones first."""
    entries = _by_preference(
        entry
        for entry in (card.get("emails") or {}).values()
        if isinstance(entry, dict) and entry.get("address")
    )
    emails = {}
    for entry in entries:
        emails.setdefault(normalize_address(entry["address"]), entry["address"])
    return list(emails.values())


def _is_photo_url(uri):
    """Whether the browser may load *uri* as a photo."""
    if not isinstance(uri, str):
        return False
    try:
        parts = urlsplit(uri)
    except ValueError:
        return False
    return parts.scheme.lower() in PHOTO_SCHEMES and bool(parts.netloc)


def _card_photo(card):
    """The URL of the preferred photo of *card*, or None.

    A photo Contacts stores gets a signed URL, which expires: the browser
    loads it as it is, with no token.
    """
    photos = _by_preference(
        media
        for media in (card.get("media") or {}).values()
        if isinstance(media, dict) and media.get("kind") == "photo"
    )
    return next(
        (media["uri"] for media in photos if _is_photo_url(media.get("uri"))), None
    )


@dataclass(frozen=True)
class AddressBookEntry:  # pylint: disable=too-many-instance-attributes
    """A card of the address book.

    A person (``individual``), an organization (``org``) or a group.
    """

    id: str
    kind: str
    name: str
    # The preferred address, the one a group is written to through.
    email: str | None
    members_count: int | None = None
    # personal: kept by the user. organization: kept by the organization.
    scope: str = "personal"
    # Every address, the preferred one first.
    emails: tuple[str, ...] = ()
    photo_url: str | None = None

    @classmethod
    def from_card(cls, card):
        """The entry of a JSContact card, or None for a card of another kind."""
        kind = card.get("kind")
        if kind not in (*CONTACT_KINDS, GROUP):
            return None
        uid = card["uid"]
        if uid.lower().startswith(UID_PREFIX):
            uid = uid[len(UID_PREFIX) :]
        emails = _card_emails(card)
        return cls(
            id=uid,
            kind=kind,
            name=_card_name(card, emails),
            email=emails[0] if emails else None,
            members_count=_vendor_property(card, "membersCount"),
            scope=_vendor_property(card, "scope") or "personal",
            emails=tuple(emails),
            photo_url=_card_photo(card),
        )


@dataclass(frozen=True)
class GroupMembers:
    """A group and its members, up to the number asked for."""

    group: AddressBookEntry
    members: list[AddressBookEntry] = field(default_factory=list)
    # All the members the user sees, also those past the number asked for.
    count: int = 0


def _error_code(response):
    """The code Contacts gives to a refusal, or None."""
    try:
        return response.json()["errors"][0]["code"]
    except (ValueError, KeyError, IndexError, TypeError):
        return None


def describe_error(error):
    """Name a failed call for the logs, without its message.

    The message of a ``requests`` error carries the URL, whose query holds
    what the user typed in the recipient field.
    """
    response = getattr(error, "response", None)
    if response is not None:
        return f"{type(error).__name__} (HTTP {response.status_code})"
    return type(error).__name__


class TokenAuth:
    """Calls Contacts as the user, with the access token of their session.

    A token that cannot be refreshed leaves Contacts out, without logging the
    user out: Contacts is only looked up in the background.
    """

    def __init__(self, request):
        # The Django request: the token refresh works on it.
        self.request = getattr(request, "_request", request)
        self.token = None

    def prepare(self):
        """The headers and body fields naming the user to Contacts."""
        self.token = get_fresh_access_token(self.request)
        if not self.token:
            raise ContactsUnavailableError("No usable access token in the session")
        return {"Authorization": f"Bearer {self.token}"}, {}

    def renew(self):
        """Get another token, the one sent having been refused."""
        # The session trusts a token for OIDC_RENEW_ID_TOKEN_EXPIRY_SECONDS,
        # which can outlast the token itself.
        renewed = get_fresh_access_token(self.request, refused_token=self.token)
        return renewed is not None and renewed != self.token


class ChannelAuth:
    """Calls Contacts as Messages, on behalf of the user, through a channel."""

    def __init__(self, channel_id, api_key, user):
        self.channel_id = channel_id
        self.api_key = api_key
        self.user = user

    def prepare(self):
        """The headers and body fields naming the user to Contacts.

        In the body: an address in the URL would end up in access logs.
        """
        identity = {"on_behalf_of": self.user.email}
        if self.user.sub:
            # Contacts looks the user up by sub, then by email, and needs the
            # sub to create one who never came.
            identity["sub"] = self.user.sub
        return {"X-Channel-Id": self.channel_id, "X-API-Key": self.api_key}, identity

    def renew(self):
        """A channel key does not expire: nothing to renew."""
        return False


class ContactsClient:
    """The calls Messages makes to Contacts, for one user.

    Once calls keep failing, Contacts is left alone for a while, for everyone.
    A client without this *breaker* calls anyway, and its failures do not
    count.
    """

    def __init__(self, base_url, auth, timeout, *, breaker=True):
        self.api_url = f"{base_url.rstrip('/')}{API_PATH}"
        self.auth = auth
        self.timeout = timeout
        self.breaker = breaker

    def _record_failure(self, operation, reason):
        """Log a failure, and leave Contacts alone once they pile up."""
        logger.warning("Contacts %s failed: %s", operation, reason)
        if not self.breaker:
            return
        try:
            failures = cache.incr(FAILURES_CACHE_KEY)
        except ValueError:
            cache.set(FAILURES_CACHE_KEY, 1, timeout=FAILURES_WINDOW)
            failures = 1
        if failures >= FAILURES_THRESHOLD:
            cache.set(
                UNAVAILABLE_CACHE_KEY,
                True,
                timeout=settings.CONTACTS_UNAVAILABLE_COOLDOWN,
            )

    def _request(self, method, path, operation, *, params=None, json=None):
        """Call Contacts, the token renewed once if refused.

        Returns the status code and the decoded answer.
        """
        if self.breaker and cache.get(UNAVAILABLE_CACHE_KEY):
            raise ContactsUnavailableError("Contacts failed recently")
        for attempt in range(2):
            headers, identity = self.auth.prepare()
            try:
                response = requests.request(
                    method,
                    f"{self.api_url}{path}",
                    params=params,
                    json={**(json or {}), **identity} or None,
                    headers=headers,
                    timeout=self.timeout,
                )
            except requests.RequestException as error:
                self._record_failure(operation, describe_error(error))
                # ``from None``: the context would bring the URL back.
                raise ContactsUnavailableError("Contacts is unreachable") from None
            if response.status_code != 401 or attempt or not self.auth.renew():
                break

        if response.status_code >= 500:
            self._record_failure(operation, f"HTTP {response.status_code}")
            raise ContactsUnavailableError("Contacts is failing")
        if response.status_code in (401, 403, 429):
            # This user's token or the channel is refused, or the user calls
            # too often: Contacts is not down for everyone.
            code = _error_code(response)
            logger.warning(
                "Contacts %s refused: HTTP %s (%s)",
                operation,
                response.status_code,
                code,
            )
            if response.status_code == 429:
                raise ContactsUnavailableError("Contacts asks to call less")
            if code == UNKNOWN_USER:
                raise ContactsUnknownUserError("Contacts does not know the user")
            raise ContactsRefusedError("Contacts refuses Messages")
        if response.status_code >= 400:
            try:
                detail = response.json()
            except ValueError:
                detail = {}
            raise ContactsRequestError(response.status_code, detail)
        if response.status_code == 204:
            return response.status_code, None
        try:
            return response.status_code, response.json()
        except ValueError:
            self._record_failure(operation, "malformed answer")
            raise ContactsUnavailableError("Contacts answered gibberish") from None

    @contextmanager
    def _reading(self, operation):
        """Turn an answer of an unexpected shape into an unavailable Contacts."""
        try:
            yield
        except (KeyError, TypeError, AttributeError):
            self._record_failure(operation, "unexpected answer")
            raise ContactsUnavailableError("Contacts answered gibberish") from None

    def search(self, query, limit=10):
        """The people, organizations and groups matching *query*, best first."""
        _status, data = self._request(
            "GET",
            "/search/",
            "search",
            params={
                "q": query,
                "kind": ",".join((*CONTACT_KINDS, GROUP)),
                "limit": limit,
            },
        )
        with self._reading("search"):
            return [
                entry
                for card in data["results"]
                if (entry := AddressBookEntry.from_card(card)) is not None
            ]

    def group_members(self, group_id, max_members):
        """The members of a group, up to *max_members*, in alphabetical order.

        Members without an address are listed too, so that the user learns
        who could not be added.
        """
        members = []
        page = 1
        while True:
            _status, data = self._request(
                "GET",
                f"/groups/{group_id}/members/",
                "group members",
                params={"page": page, "page_size": MEMBERS_PAGE_SIZE},
            )
            with self._reading("group members"):
                members.extend(
                    entry
                    for card in data["results"]
                    if (entry := AddressBookEntry.from_card(card)) is not None
                )
                if not data["next"] or len(members) >= max_members:
                    break
            page += 1
        with self._reading("group members"):
            return GroupMembers(
                group=AddressBookEntry.from_card(data["group"]),
                members=members[:max_members],
                count=data["count"],
            )

    def add_contact(self, email, name=""):
        """Add a person to the address book of the user.

        Returns the entry and whether it was created: the user may already
        see one for this address, theirs or their organization's.
        """
        status, card = self._request(
            "POST", "/contacts/", "add contact", json={"email": email, "name": name}
        )
        with self._reading("add contact"):
            return AddressBookEntry.from_card(card), status == 201

    def find_contact(self, email):
        """The contact of the user's address book holding *email*, or None.

        Contacts looks up no address: its search finds the address, and the
        first card holding it exactly is kept. An address Contacts collected
        is not in the address book: adding it makes it a contact.
        """
        address = normalize_address(email)
        _status, data = self._request(
            "GET",
            "/search/",
            "contact lookup",
            params={"q": email, "kind": ",".join(CONTACT_KINDS), "limit": LOOKUP_LIMIT},
        )
        with self._reading("contact lookup"):
            for card in data["results"]:
                if card.get("kind") not in CONTACT_KINDS or _is_collected(card):
                    continue
                if any(
                    normalize_address(other) == address for other in _card_emails(card)
                ):
                    return AddressBookEntry.from_card(card)
        return None

    def report_sent(self, people):
        """Tell Contacts that the user wrote to *people*, (address, name) pairs.

        Contacts ranks them higher among the suggestions of the user, and
        keeps the addresses the user has no contact for as their other
        contacts, under these names.
        """
        self._request(
            "POST",
            "/interactions/",
            "report sent message",
            json={
                "kind": "email_sent",
                "items": [{"email": email, "name": name} for email, name in people],
            },
        )

    def report_history(self, items):
        """Give Contacts the whole history of the user with some addresses.

        For each address, Contacts keeps the higher of what it has and what it
        gets, never the sum: the same call can be sent again.
        """
        self._request(
            "POST",
            "/interactions/history/",
            "report sent history",
            json={"kind": "email_sent", "items": items},
        )


def is_contacts_enabled():
    """Whether Messages is set up to call Contacts as its users."""
    return bool(settings.CONTACTS_BASE_URL and settings.OIDC_STORE_ACCESS_TOKEN)


def is_reporting_enabled():
    """Whether Messages tells Contacts who its users write to.

    Reports are sent from a worker, with no session to take a token from:
    they need a Contacts channel holding ``interactions:write``.
    """
    return bool(
        settings.CONTACTS_BASE_URL
        and settings.CONTACTS_CHANNEL_ID
        and settings.CONTACTS_CHANNEL_API_KEY
    )


def get_reporting_client(user, *, timeout=REPORT_TIMEOUT, breaker=True):
    """The client reporting to Contacts what *user* did, through the channel."""
    if not is_reporting_enabled():
        raise ContactsUnavailableError("Reports to Contacts are not configured")
    return ContactsClient(
        settings.CONTACTS_BASE_URL,
        ChannelAuth(
            settings.CONTACTS_CHANNEL_ID, settings.CONTACTS_CHANNEL_API_KEY, user
        ),
        timeout,
        breaker=breaker,
    )


def get_contacts_client(request):
    """The client calling Contacts as the user of *request*."""
    if not is_contacts_enabled():
        raise ContactsUnavailableError("Contacts is not configured")
    return ContactsClient(
        settings.CONTACTS_BASE_URL, TokenAuth(request), settings.CONTACTS_TIMEOUT
    )
