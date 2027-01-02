"""Minimal CalDAV client for calendar invite management.

Implements only the CalDAV operations we need (list calendars, search
events, add event, RSVP) directly over HTTP using ``requests`` and
``icalendar`` for parsing, rather than pulling in the full ``caldav``
library's dependency surface.
"""

# pylint: disable=too-many-lines

import logging
import re
import time
import uuid
from copy import deepcopy
from dataclasses import replace
from datetime import date, datetime, timezone
from enum import StrEnum
from urllib.parse import quote, unquote, urljoin, urlparse
from xml.sax.saxutils import escape as xml_escape

from django.conf import settings as django_settings
from django.core.cache import cache

import defusedxml.ElementTree as ET
import requests
from defusedxml.ElementTree import ParseError as DefusedParseError
from icalendar.parser import Contentlines

from core.fields import UnreadableValue
from core.mda.addresses import ascii_lower
from core.services.calendar.answer import (
    check_invitation,
    finish_reply,
    merge_answer,
    prepare_reply,
    set_answer,
    set_schedule_agent_client,
)
from core.services.calendar.attendees import attendee_key
from core.services.calendar.ics_rebuild import rebuild_for_storage
from core.services.calendar.reply import ReplyOutcome, answers_by_key, parse_reply
from core.services.calendar.reply_order import (
    ReplyOrder,
    ReplyState,
    reply_order_key,
    reply_order_ttl,
)
from core.services.calendar.untrusted_ics import UnsafeTimeZoneError, parse_ics
from core.services.ssrf import (
    NoRedirectSession,
    SSRFProtectedAdapter,
    SSRFValidationError,
    validate_hostname,
)
from core.services.total_timeout import TotalTimeoutAdapter

logger = logging.getLogger(__name__)

# Seconds, to connect.
CALDAV_TIMEOUT = 20
# Seconds, for one request with its answer, and for all the requests of a
# service unless its caller sets another ``deadline``.
CALDAV_TIME_LIMIT = 60
# The server may be one a user configured.
MAX_RESPONSE_BYTES = 20 * 1024 * 1024

# Why ``apply_reply`` leaves an event that ``parse_ics`` refuses.
UNSAFE_TIME_ZONE = "unsafe-time-zone"

DAV_NS = "DAV:"
CALDAV_NS = "urn:ietf:params:xml:ns:caldav"
APPLE_ICAL_NS = "http://apple.com/ns/ical/"
CS_NS = "http://calendarserver.org/ns/"
# suitenumerique/calendars custom extension. Currently exposes
# ``calendar-owner-type`` (MAILBOX vs. user's own) so we don't have to
# infer it from the principal URL shape.
LASUITE_NS = "http://lasuite.numerique.gouv.fr/ns/"

# Accept only #RRGGBB / #RGB hex from the calendar server's color property —
# anything else is treated as no color (defensive against attacker-controlled
# values flowing into React inline styles).
_HEX_COLOR_RE = re.compile(r"^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6})$")


def _has_uid(ics, uid):
    """Tell if an ICS text has a UID property with the value ``uid``.

    The check does not parse the calendar into components. It unfolds the
    content lines and splits only the lines that start with "UID". A UID in
    the value of another property, such as SUMMARY, does not match. The value
    must be equal to ``uid``, with the same case.
    """
    for line in Contentlines.from_ical(ics):
        if line[:3].upper() != "UID":
            continue
        try:
            name, _params, value = line.parts()
        except ValueError:
            continue
        if name.upper() == "UID" and value == uid:
            return True
    return False


class ITIPMethod(StrEnum):
    """The iTIP methods of a calendar message (RFC 5546)."""

    PUBLISH = "PUBLISH"
    REQUEST = "REQUEST"
    REPLY = "REPLY"
    ADD = "ADD"
    CANCEL = "CANCEL"
    REFRESH = "REFRESH"
    COUNTER = "COUNTER"
    DECLINECOUNTER = "DECLINECOUNTER"


def _q(ns, tag):
    return f"{{{ns}}}{tag}"


def _format_utc(dt):
    # Reject naive datetimes — silently formatting them as UTC would lie
    # about the wall-clock value sent to the CalDAV server.
    if dt.tzinfo is None:
        raise ValueError("Naive datetime; pass a timezone-aware datetime.")
    return dt.astimezone(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


_UNUSABLE = object()


def _event_date(component, name):
    """The date or datetime of ``component``'s ``name`` property.

    None when absent. ``_UNUSABLE`` when it cannot be read: repeated (a list),
    unparseable (icalendar raises on access), or not a single date or
    datetime (``VALUE=PERIOD``).
    """
    prop = component.get(name)
    if prop is None:
        return None
    try:
        value = prop.dt
    except Exception:  # pylint: disable=broad-exception-caught
        return _UNUSABLE
    return value if isinstance(value, date) else _UNUSABLE


class CalDAVError(Exception):
    """CalDAV protocol or server error.

    ``status_code`` is the upstream HTTP status when the failure was an
    HTTP response (4xx/5xx); None for network-level errors, validation
    failures, or anything that didn't yield an HTTP status.
    """

    def __init__(self, message, status_code=None):
        super().__init__(message)
        self.status_code = status_code


class CalDAVTransientError(CalDAVError):
    """CalDAV failure that can succeed on a later attempt.

    Covers network failures, rate limits (429) and server errors (5xx).
    """


def _event_gone():
    """Return the error for an event that is no longer at its URL.

    The organizer can move or remove the event between the search and the
    write. The task then searches for the event again.
    """
    return CalDAVTransientError("The event is no longer at its URL", status_code=404)


def _no_change_reason(outcomes):
    """Return the reason why the answers of a reply change nothing.

    An answer that applies and still changes nothing is hidden by the newer
    replies.
    """
    if ReplyOutcome.APPLIED in outcomes:
        return ReplyOutcome.SUPERSEDED
    return outcomes[0]


def _parse_event(ics_data):
    """``parse_ics``, with a refusal as a CalDAVError."""
    try:
        return parse_ics(ics_data)
    except UnsafeTimeZoneError as exc:
        raise CalDAVError("This event cannot be stored: its data is invalid.") from exc


def _rebuild(cal):
    """``rebuild_for_storage``, with a refusal as a CalDAVError.

    It also refuses an event that ``parse_ics`` cannot read back, such as one
    with a broken VTIMEZONE: no later answer to it could be saved.
    """
    try:
        rebuilt = rebuild_for_storage(cal)
        parse_ics(rebuilt.to_ical().decode("utf-8"))
    except ValueError as exc:
        raise CalDAVError("This event cannot be stored: its data is invalid.") from exc
    return rebuilt


def _load_body(resp):
    """Load the body of a streamed response, as Requests does without
    ``stream``, but refuse one over ``MAX_RESPONSE_BYTES`` once decompressed."""
    body = bytearray()
    for chunk in resp.iter_content(chunk_size=65536):
        body += chunk
        if len(body) > MAX_RESPONSE_BYTES:
            resp.close()
            raise CalDAVError("The answer of the CalDAV server is too large.")
    resp._content = bytes(body)  # noqa: SLF001  # pylint: disable=protected-access


def _parse_xml(resp):
    """The root element of an answer. A wrong URL often answers in HTML."""
    try:
        return ET.fromstring(resp.text)
    # ValueError: an XML entity (defusedxml), or a charset with no text codec.
    except (DefusedParseError, ValueError) as exc:
        raise CalDAVError("The CalDAV server answered with invalid XML.") from exc


def _resolve_href(base_url, href):
    """The absolute URL of an ``href`` the server sent."""
    try:
        return urljoin(base_url, href.strip())
    except ValueError as exc:
        raise CalDAVError("The CalDAV server answered with an invalid URL.") from exc


class CalDAVService:  # pylint: disable=too-many-instance-attributes
    """Minimal CalDAV client (HTTP + icalendar, no full caldav lib)."""

    def __init__(self, url, username="", password="", headers=None, ssrf_protect=False):
        self.url = url
        self.username = username
        self.password = password
        self.extra_headers = headers or {}
        self.ssrf_protect = ssrf_protect
        # A ``time.monotonic()`` value: no request starts or goes on after it.
        self.deadline = time.monotonic() + CALDAV_TIME_LIMIT
        self._session = None
        self._home_set = None
        # Created with the session.
        self._adapter = None

    @property
    def session(self):
        """Lazily-created ``NoRedirectSession`` with auth and headers applied.

        When ``ssrf_protect`` is True (per-mailbox channels — URL is
        user-supplied and untrusted), an ``SSRFProtectedAdapter`` is
        mounted so every request resolves the hostname through
        ``validate_hostname`` (rejecting private/loopback IPs) and pins
        the resulting IP to defeat DNS-rebinding. Untrusted-input
        scheme/private-IP checks at config time (see ``from_channel``)
        already filter the obvious cases; this is the per-request
        guarantee.
        """
        if self._session is None:
            s = NoRedirectSession()
            if self.username or self.password:
                s.auth = (self.username, self.password)
            s.headers.update(self.extra_headers)
            self._adapter = (
                self._build_ssrf_adapter()
                if self.ssrf_protect
                else TotalTimeoutAdapter()
            )
            # Mount under the *scheme* prefix so every absolute URL
            # we issue (PROPFIND/REPORT/PUT, possibly to the server's
            # advertised href on the same origin) flows through the
            # adapter.
            s.mount("https://", self._adapter)
            s.mount("http://", self._adapter)
            self._session = s
        return self._session

    def _build_ssrf_adapter(self):
        """Resolve the configured URL once, pin the IP, return adapter.

        Called lazily on session creation. Raises ``CalDAVError`` if the
        hostname resolves to a blocked range — propagating up turns this
        into a 502 to the caller, surfaced as
        "CalDAV server returned an error" in the UI.
        """
        parsed = urlparse(self.url)
        if parsed.scheme not in {"http", "https"}:
            raise CalDAVError(
                f"CalDAV URL scheme '{parsed.scheme}' is not allowed (http/https only)."
            )
        if not parsed.hostname:
            raise CalDAVError("CalDAV URL has no hostname.")
        try:
            ips = validate_hostname(parsed.hostname, allow_ip_literal=False)
        except SSRFValidationError as exc:
            raise CalDAVError(f"CalDAV URL host rejected: {exc}") from exc
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        return SSRFProtectedAdapter(
            dest_ip=ips[0],
            dest_port=port,
            original_hostname=parsed.hostname,
            original_scheme=parsed.scheme,
        )

    def _request(self, method, url, **kwargs):
        # Belt-and-braces SSRF guard: the session carries Basic Auth that
        # would otherwise leak to any host the server response steers us
        # toward (PROPFIND hrefs are server-controlled and can be absolute,
        # cross-origin URLs). Pin every outbound request to the configured
        # CalDAV origin.
        if not self._same_origin(url):
            logger.warning(
                "CalDAV SSRF guard tripped: refused %s to %s (configured: %s)",
                method,
                url,
                self.url,
            )
            raise CalDAVError(
                f"Refusing {method} to {url}: not on configured CalDAV origin."
            )
        kwargs.setdefault("timeout", CALDAV_TIMEOUT)
        # Never follow redirects. The same-origin guard above only validates
        # the *initial* URL; without this, a CalDAV server (especially a
        # third-party one configured via a per-mailbox Channel) could 302
        # us to an attacker-controlled host, bypassing the guard.
        kwargs.setdefault("allow_redirects", False)
        try:
            session = self.session
            if self._adapter is not None:
                self._adapter.deadline = min(
                    self.deadline, time.monotonic() + CALDAV_TIME_LIMIT
                )
            resp = session.request(method, url, stream=True, **kwargs)
            # The body of an error is not used: its size must not hide the status.
            if resp.status_code < 400:
                _load_body(resp)
        except requests.exceptions.RequestException as exc:
            # Surface network-level failures (timeout, connection reset, DNS,
            # SSL) as CalDAVError so callers can handle them uniformly with
            # protocol errors instead of leaking ``requests`` exceptions.
            raise CalDAVTransientError(f"{method} {url} failed: {exc}") from exc
        if resp.status_code >= 400:
            resp.close()
            transient = resp.status_code == 429 or resp.status_code >= 500
            raise (CalDAVTransientError if transient else CalDAVError)(
                f"{method} {url} failed: HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        return resp

    def _propfind(self, url, body, depth="0"):
        return self._request(
            "PROPFIND",
            url,
            data=body.encode("utf-8"),
            headers={
                "Depth": str(depth),
                "Content-Type": "application/xml; charset=utf-8",
            },
        )

    @property
    def home_set(self):
        """Calendar-home-set URL, resolved lazily via principal discovery.

        Falls back to the configured URL if discovery fails (for servers or
        URLs that already point directly at the home set). A transient error
        does not fall back: it propagates, so that the caller can try again.
        """
        if self._home_set is not None:
            return self._home_set
        try:
            self._home_set = self._discover_home_set() or self.url
        except CalDAVTransientError:
            raise
        except (CalDAVError, AttributeError) as exc:
            # CalDAVError: protocol/HTTP/network, malformed PROPFIND XML.
            # AttributeError: a defusedxml node was None where we expected
            # it (server returned partial body).
            # Anything else (programmer error) should NOT be swallowed —
            # let it bubble so a true bug surfaces instead of silently
            # falling back to the configured URL.
            logger.debug(
                "home-set discovery failed for %s (%s), using URL directly",
                self.url,
                exc,
                exc_info=True,
            )
            self._home_set = self.url
        return self._home_set

    def _discover_home_set(self):
        body = (
            '<?xml version="1.0"?>'
            '<d:propfind xmlns:d="DAV:">'
            "<d:prop><d:current-user-principal/></d:prop>"
            "</d:propfind>"
        )
        root = _parse_xml(self._propfind(self.url, body, depth="0"))
        principal_href = root.findtext(
            f".//{_q(DAV_NS, 'current-user-principal')}/{_q(DAV_NS, 'href')}"
        )
        principal_url = (
            _resolve_href(self.url, principal_href) if principal_href else self.url
        )

        body = (
            '<?xml version="1.0"?>'
            '<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
            "<d:prop><c:calendar-home-set/></d:prop>"
            "</d:propfind>"
        )
        root = _parse_xml(self._propfind(principal_url, body, depth="0"))
        home_href = root.findtext(
            f".//{_q(CALDAV_NS, 'calendar-home-set')}/{_q(DAV_NS, 'href')}"
        )
        if not home_href:
            return principal_url
        return _resolve_href(self.url, home_href)

    def list_calendars(self, writable_only=False):
        """List all calendars with a single PROPFIND depth=1 (no N+1).

        When ``writable_only`` is True, calendars the current user cannot
        write to (read-only shares, subscribed calendars) are filtered out
        based on the DAV ``current-user-privilege-set``. Servers that do
        not advertise the privilege set are trusted (the calendar is kept)
        to avoid hiding legitimate writable calendars on minimal CalDAV
        implementations.
        """
        body = (
            '<?xml version="1.0"?>'
            '<d:propfind xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav"'
            ' xmlns:a="http://apple.com/ns/ical/"'
            ' xmlns:cs="http://calendarserver.org/ns/"'
            ' xmlns:ls="http://lasuite.numerique.gouv.fr/ns/">'
            "<d:prop>"
            "<d:displayname/><d:resourcetype/><a:calendar-color/>"
            "<a:calendar-order/>"
            "<d:current-user-privilege-set/>"
            "<cs:invite/>"
            "<ls:calendar-owner-type/>"
            "</d:prop>"
            "</d:propfind>"
        )
        root = _parse_xml(self._propfind(self.home_set, body, depth="1"))
        result = []
        for response in root.findall(_q(DAV_NS, "response")):
            href = response.findtext(_q(DAV_NS, "href"))
            if not href:
                continue
            href = href.strip()
            rtype = response.find(f".//{_q(DAV_NS, 'resourcetype')}")
            if rtype is None or rtype.find(_q(CALDAV_NS, "calendar")) is None:
                continue
            if writable_only and not self._response_is_writable(response):
                continue
            displayname = response.findtext(f".//{_q(DAV_NS, 'displayname')}") or href
            color = self._parse_color(
                response.findtext(f".//{_q(APPLE_ICAL_NS, 'calendar-color')}")
            )
            order = self._parse_order(
                response.findtext(f".//{_q(APPLE_ICAL_NS, 'calendar-order')}")
            )
            owner_email, owner_type = self._parse_owner(response)
            result.append(
                {
                    "id": _resolve_href(self.url, href),
                    "name": displayname.strip(),
                    "color": color,
                    "order": order,
                    "owner_email": owner_email,
                    "owner_type": owner_type,
                }
            )
        # Honour the user's manual ordering from the Calendars UI (Apple's
        # ``calendar-order`` property, written via PROPPATCH by the
        # suitenumerique/calendars frontend). Calendars without an order
        # value go after the ordered ones, in original server order — so
        # adding a new calendar doesn't push it ahead of explicitly-ranked
        # ones. Python's ``sorted`` is stable, which preserves server
        # order within each bucket.
        result.sort(key=lambda c: (c["order"] is None, c["order"] or 0))
        return result

    @staticmethod
    def _parse_owner(response):
        """Extract (owner_email, owner_type) from a calendar PROPFIND response.

        Owner type comes from the suitenumerique
        ``ls:calendar-owner-type`` extension: ``MAILBOX`` for shared-mailbox
        calendars, absent (404 in the propstat) for the user's own
        calendars — which we report as ``USER``. We deliberately avoid
        guessing the type from the principal URL shape; the extension is
        authoritative.

        The owner's email is the last non-empty path segment of
        ``cs:invite/cs:organizer/d:href`` — the suite emits a principal
        href like ``/.../principals/users/<email>`` or
        ``/.../principals/mailboxes/<email>``, and the trailing segment is
        the address. URL-decoded so percent-encoded ``@`` (RFC-legal but
        emitted by some servers) matches the plain mailto: addresses in
        event ATTENDEE entries.

        Returns ``(None, None)`` for CalDAV servers that don't expose
        ``cs:invite`` (non-suitenumerique implementations) — callers should
        treat that as "owner unknown" and fall back to mailbox-email
        matching.
        """
        organizer_href = response.findtext(
            f".//{_q(CS_NS, 'invite')}/{_q(CS_NS, 'organizer')}/{_q(DAV_NS, 'href')}"
        )
        if not organizer_href:
            return None, None
        last_segment = organizer_href.strip().rstrip("/").rsplit("/", 1)[-1]
        if not last_segment:
            return None, None
        owner_email = unquote(last_segment)

        raw_type = response.findtext(f".//{_q(LASUITE_NS, 'calendar-owner-type')}")
        owner_type = "MAILBOX" if (raw_type or "").strip() == "MAILBOX" else "USER"
        return owner_email, owner_type

    @staticmethod
    def _parse_order(raw):
        """Parse Apple ``calendar-order`` (integer sort key) defensively.

        The property is written by the suitenumerique/calendars frontend
        as a decimal integer, but the value flows through user input
        (PROPPATCH from the browser) so we must not trust the format.
        Returns None for missing/malformed values — those calendars sort
        last while preserving server order among themselves.
        """
        if not raw:
            return None
        try:
            return int(raw.strip())
        except (ValueError, TypeError):
            return None

    @staticmethod
    def _parse_color(raw):
        """Validate a CalDAV ``calendar-color`` value as a 3- or 6-digit hex.

        Some servers return 8-hex (#RRGGBBAA) — trim alpha for CSS. Anything
        else (named colors, rgb(), garbage) is rejected to keep
        attacker-controlled strings out of the frontend's inline ``style``.
        """
        if not raw:
            return None
        value = raw.strip()
        if len(value) == 9 and value.startswith("#"):
            value = value[:7]
        return value if _HEX_COLOR_RE.match(value) else None

    @staticmethod
    def _response_is_writable(response):
        """Whether the DAV response advertises a write privilege.

        Absence of ``current-user-privilege-set`` is treated as writable
        (minimal CalDAV servers don't advertise ACLs); presence with no
        write-family privilege is treated as read-only.
        """
        priv_set = response.find(f".//{_q(DAV_NS, 'current-user-privilege-set')}")
        if priv_set is None:
            return True
        write_tags = {
            _q(DAV_NS, "write"),
            _q(DAV_NS, "write-content"),
            _q(DAV_NS, "all"),
        }
        for priv in priv_set.iter(_q(DAV_NS, "privilege")):
            for child in priv:
                if child.tag in write_tags:
                    return True
        return False

    def check_conflicts(self, start, end, exclude_uid=None, attendee_email=None):
        """Find conflicts and the existing PARTSTAT per identity for the UID.

        Returns ``{"conflicts": [...], "existing_partstats": {identity: str}}``.

        Events whose UID matches ``exclude_uid`` are NOT returned as
        conflicts (a prior import of the same invite should not flag the
        event as conflicting with itself).

        A mailbox can act through several attendee-owned calendars (the
        suitenumerique/calendars CalDAV server exposes each calendar's
        ``owner_email``). The stored copy living in calendar X speaks for
        X's owner, so the excluded event is inspected for *that owner's*
        PARTSTAT, keyed by identity in ``existing_partstats`` — letting the
        UI pre-select the right prior RSVP for whichever calendar is
        selected (and avoid re-prompting for a choice already made).
        ``attendee_email`` is the fallback identity for servers that don't
        expose ``owner_email``.
        """
        conflicts = []
        existing_partstats = {}
        for cal in self.list_calendars():
            try:
                events = self._calendar_query(cal["id"], start, end)
            except CalDAVError:
                logger.exception(
                    "Error searching for conflicts on calendar %s", cal["name"]
                )
                continue
            # The identity a copy in this calendar speaks for: its owner
            # when the server exposes it, otherwise the acting mailbox
            # (servers without owner metadata behave as before).
            # ASCII fold only, not the full ``attendee_key``: this becomes a
            # key in the ``existing_partstats`` payload and the client looks
            # its own identity up in it, with no way to punycode a domain. The
            # matching below still uses the full key on both sides.
            owner_lc = (
                ascii_lower(cal.get("owner_email") or attendee_email or "") or None
            )
            for ics_text in events:
                summary = self._summarize_event(ics_text, cal["name"])
                if summary is None:
                    continue
                if exclude_uid and summary.get("uid") == exclude_uid:
                    # Per-identity PARTSTAT, keyed by the calendar owner.
                    # First match wins per identity.
                    if owner_lc and owner_lc not in existing_partstats:
                        owner_partstat = self._extract_partstat(ics_text, owner_lc)
                        if owner_partstat is not None:
                            existing_partstats[owner_lc] = owner_partstat
                    continue
                # UIDs are used only for the self-exclusion filter above —
                # they can carry internal routing info (incident IDs, etc.)
                # so don't leak them to the API client.
                summary.pop("uid", None)
                conflicts.append(summary)
        return {"conflicts": conflicts, "existing_partstats": existing_partstats}

    @staticmethod
    def _extract_partstat(ics_text, attendee_email_lc):
        """Return PARTSTAT of ``attendee_email_lc`` (lowercased) in ``ics_text``.

        Returns ``None`` if the event is unparseable or the attendee
        is absent — callers should treat ``None`` as "no prior RSVP".
        """
        try:
            cal = parse_ics(ics_text)
        except Exception:  # pylint: disable=broad-exception-caught
            return None
        for comp in cal.walk("VEVENT"):
            attendees = comp.get("ATTENDEE")
            if attendees is None:
                continue
            if not isinstance(attendees, list):
                attendees = [attendees]
            for att in attendees:
                if attendee_key(att) == attendee_key(attendee_email_lc):
                    val = att.params.get("PARTSTAT")
                    return str(val) if val else None
        return None

    def _calendar_query(self, calendar_url, start, end):
        body = (
            '<?xml version="1.0"?>'
            '<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
            "<d:prop><c:calendar-data/></d:prop>"
            "<c:filter>"
            '<c:comp-filter name="VCALENDAR">'
            '<c:comp-filter name="VEVENT">'
            f'<c:time-range start="{_format_utc(start)}" end="{_format_utc(end)}"/>'
            "</c:comp-filter>"
            "</c:comp-filter>"
            "</c:filter>"
            "</c:calendar-query>"
        )
        resp = self._request(
            "REPORT",
            calendar_url,
            data=body.encode("utf-8"),
            headers={
                "Depth": "1",
                "Content-Type": "application/xml; charset=utf-8",
            },
        )
        root = _parse_xml(resp)
        data_key = f".//{_q(CALDAV_NS, 'calendar-data')}"
        return [
            data
            for r in root.findall(_q(DAV_NS, "response"))
            if (data := r.findtext(data_key))
        ]

    def _find_by_uid(self, calendar_url, uid):
        """Yield ``(href, etag, calendar_data)`` for the events with ``uid``.

        The href is the real path of the resource and the etag its version.
        A write back needs both, with If-Match.

        First, it reads the resource ``<uid>.ics``. The clients of the suite
        give this name to an event, so this GET usually finds it. The REPORT
        runs only when the caller asks for more events. It searches the whole
        calendar, and its ``text-match`` also finds each UID that contains
        ``uid``. Only the events with exactly ``uid`` come out. The resource
        of the GET does not come out again with the same ETag. Without an
        ETag, nothing tells that it is the same version, so it can come out
        again.
        """
        found = None
        url = self._event_url(calendar_url, uid)
        ics, etag = self._probe_resource(url) if url else (None, None)
        if ics is not None:
            found = (url, etag) if etag else None
            yield url, etag, ics
        for href, etag, data in self._report_by_uid(calendar_url, uid):
            if (href, etag) != found and _has_uid(data, uid):
                yield href, etag, data

    def _probe_resource(self, url):
        """Return ``(ics_text, etag)`` of a resource that may not exist.

        A resource that does not exist, or that the user cannot read, gives
        ``(None, None)``. A server can answer 403 for a name that it refuses.
        """
        try:
            return self._get_resource(url)
        except CalDAVError as exc:
            if exc.status_code != 403:
                raise
            return None, None

    def _report_by_uid(self, calendar_url, uid):
        """Return ``(href, etag, calendar_data)`` for each event whose UID contains ``uid``."""
        body = (
            '<?xml version="1.0"?>'
            '<c:calendar-query xmlns:d="DAV:" xmlns:c="urn:ietf:params:xml:ns:caldav">'
            "<d:prop><d:getetag/><c:calendar-data/></d:prop>"
            "<c:filter>"
            '<c:comp-filter name="VCALENDAR">'
            '<c:comp-filter name="VEVENT">'
            '<c:prop-filter name="UID">'
            f'<c:text-match collation="i;octet">{xml_escape(uid)}</c:text-match>'
            "</c:prop-filter>"
            "</c:comp-filter>"
            "</c:comp-filter>"
            "</c:filter>"
            "</c:calendar-query>"
        )
        resp = self._request(
            "REPORT",
            calendar_url,
            data=body.encode("utf-8"),
            headers={
                "Depth": "1",
                "Content-Type": "application/xml; charset=utf-8",
            },
        )
        root = _parse_xml(resp)
        data_key = f".//{_q(CALDAV_NS, 'calendar-data')}"
        etag_key = f".//{_q(DAV_NS, 'getetag')}"
        out = []
        for r in root.findall(_q(DAV_NS, "response")):
            href = r.findtext(_q(DAV_NS, "href"))
            data = r.findtext(data_key)
            if href and data:
                # REPORT hrefs are relative to the request URI; resolve against
                # the queried calendar URL (absolute hrefs pass through unchanged)
                # so the follow-up GET/PUT hits the right resource.
                resource_url = _resolve_href(calendar_url, href)
                out.append((resource_url, (r.findtext(etag_key) or "").strip(), data))
        return out

    def _put_resource(self, resource_url, ics_data, etag=None):
        """This method returns the ETag from the PUT response or an empty string.

        If the caller supplies an ETag, the request includes If-Match.
        The method raises CalDAVError for a non-2xx response. This includes
        redirects and failed preconditions (412).
        """
        data = ics_data.encode("utf-8") if isinstance(ics_data, str) else ics_data
        headers = {"Content-Type": "text/calendar; charset=utf-8"}
        if etag:
            headers["If-Match"] = etag
        resp = self._request("PUT", resource_url, data=data, headers=headers)
        if not 200 <= resp.status_code < 300:
            raise CalDAVError(
                f"PUT {resource_url} failed: HTTP {resp.status_code}",
                status_code=resp.status_code,
            )
        return (resp.headers.get("ETag") or "").strip()

    def _get_resource(self, resource_url):
        """Return ``(ics_text, etag)`` for a resource, or ``(None, None)`` if gone.

        It reads the text as UTF-8 (RFC 5545 §3.1.4). Without a charset in
        Content-Type, Requests reads a ``text/*`` answer as Latin-1. For text
        that is not UTF-8, it keeps the decoding of Requests.
        """
        try:
            resp = self._request(
                "GET", resource_url, headers={"Accept": "text/calendar"}
            )
        except CalDAVError as exc:
            if exc.status_code == 404:
                return None, None
            raise
        etag = (resp.headers.get("ETag") or "").strip()
        try:
            return resp.content.decode("utf-8"), etag
        except UnicodeDecodeError:
            return resp.text, etag

    @staticmethod
    def _summarize_event(ics_text, calendar_name):
        try:
            cal = parse_ics(ics_text)
        except Exception:  # pylint: disable=broad-exception-caught
            logger.warning("Could not parse conflicting event", exc_info=True)
            return None
        for comp in cal.walk("VEVENT"):
            start = _event_date(comp, "DTSTART")
            end = _event_date(comp, "DTEND")
            if _UNUSABLE in (start, end):
                # Unreadable, repeated or of the wrong type: one such event
                # in a calendar must not fail every conflict check.
                logger.warning("Skipping conflicting event with an unusable date")
                continue
            uid = comp.get("UID")
            # All-day events carry a ``date`` (not ``datetime``) — surface
            # the distinction so the UI can format without TZ conversion.
            # ``new Date("2026-06-01")`` in JS parses as midnight UTC, then
            # converts to local time; for users west of UTC the date can
            # display as the day *before*. The ``all_day`` flag lets the
            # client opt into a date-only formatter for those.
            return {
                "uid": str(uid) if uid else None,
                "summary": str(comp.get("SUMMARY") or "Untitled event"),
                "start": start.isoformat() if start else None,
                "end": end.isoformat() if end else None,
                "all_day": bool(start) and not isinstance(start, datetime),
                "calendar_name": calendar_name,
            }
        return None

    def add_event(self, ics_data, calendar_id=None):
        """Store an event on the selected calendar (or the default one).

        Raises CalDAVError for an iTIP REPLY or COUNTER. These hold an answer
        from an attendee, not a full event.
        """
        cal = _parse_event(ics_data)
        method = str(cal.get("METHOD") or "").upper()
        if method in (ITIPMethod.REPLY, ITIPMethod.COUNTER):
            raise CalDAVError(
                "An answer to an invitation cannot be added to a calendar."
            )
        cal = _rebuild(cal)
        # A personal import must not send invitations to every attendee
        # when the calendar owner is the organizer.
        set_schedule_agent_client(cal)
        self._put_event(
            self._pick_calendar_url(calendar_id),
            cal.to_ical().decode("utf-8"),
        )
        return True

    def respond_to_event(self, ics_data, response, attendee_email, calendar_id=None):
        """Save the RSVP in the selected calendar, even for a decline.

        Try the calendar owner's address first, then the mailbox address.
        Raise CalDAVError before the write if neither address matches.

        Return True when the server accepts the write. The server controls
        delivery of the iTIP REPLY to the organizer.
        """
        cal = _parse_event(ics_data)
        reason = check_invitation(cal)
        if reason:
            raise CalDAVError(f"{reason} The answer was not saved.")
        calendar = self._pick_calendar(calendar_id)

        events = cal.walk("VEVENT")
        for identity in (calendar.get("owner_email"), attendee_email):
            if identity and set_answer(events, identity, response):
                break
        else:
            raise CalDAVError(
                "Mailbox is not an attendee of this event; "
                "RSVP would not notify the organizer."
            )

        cal = _rebuild(cal)

        self._write_answer(calendar["id"], cal, identity, response)
        return True

    def _write_answer(self, calendar_url, cal, identity, response):
        """Update the first copy with the requested UID or create one.

        The server can choose its own filename for the invitation.
        Each update uses If-Match with the ETag of the copy.

        If the merge fails, Messages writes nothing. If the operation stops
        between PUTs, the calendar can contain the new schedule without
        the answer.
        """
        uid = next((str(c.get("UID") or "") for c in cal.walk("VEVENT")), "")
        copies = self._find_by_uid(calendar_url, uid) if uid else ()
        for resource_url, etag, stored in copies:
            # The filename alone cannot identify the event. An unrelated
            # resource needs no ETag or second read.
            copy = parse_ics(stored) if stored else None
            if copy is not None and not self._event_has_uid(copy, uid):
                continue
            # A second read must supply both the event and its ETag.
            version = etag
            if not version:
                data, version = self._get_resource(resource_url)
                copy = parse_ics(data) if data else None
                if copy is not None and not self._event_has_uid(copy, uid):
                    continue
            if copy is None or not version:
                raise CalDAVError(
                    "The calendar gives no version of the event. "
                    "The answer was not saved."
                )
            old = deepcopy(copy)
            reason = merge_answer(copy, cal, identity, response)
            if reason:
                raise CalDAVError(f"{reason} The answer was not saved.")
            held = prepare_reply(copy, old, identity)
            if held is not None:
                copy, version = self._write_held_update(
                    resource_url, held, version, copy, identity
                )
            self._put_resource(resource_url, copy.to_ical().decode("utf-8"), version)
            return
        self._create_event(calendar_url, uid, cal.to_ical().decode("utf-8"))

    def _write_held_update(self, resource_url, held, version, answer, identity):
        """Save the schedule and return the copy and ETag for the final PUT.

        If the first PUT gives no strong ETag, read the event again.
        Apply the answer to that copy only if all entries still match
        the schedule and participation state from the first PUT.
        """
        body = held.to_ical().decode("utf-8")
        written = self._put_resource(resource_url, body, version)
        if written and not written.startswith("W/"):
            return answer, written
        data, version = self._get_resource(resource_url)
        if not data or not version or version.startswith("W/"):
            raise CalDAVError(
                "The calendar gives no version of the event. The answer was not saved."
            )
        current = parse_ics(data)

        if not finish_reply(current, held, answer, identity):
            raise CalDAVError(
                "The event changed in the calendar. The answer was not saved."
            )
        return current, version

    def _create_event(self, calendar_url, uid, ics_data):
        """The request uses If-None-Match: * to protect existing events.

        Messages uses a random filename if the UID is unsafe in a URL path.
        """
        url = self._event_url(calendar_url, uid) or self._event_url(
            calendar_url, str(uuid.uuid4())
        )
        try:
            resp = self._request(
                "PUT",
                url,
                data=ics_data.encode("utf-8"),
                headers={
                    "Content-Type": "text/calendar; charset=utf-8",
                    "If-None-Match": "*",
                },
            )
        except CalDAVError as exc:
            if exc.status_code not in (409, 412):
                raise
            raise CalDAVError(
                "The calendar already has another event with this name or "
                "UID. The answer was not saved.",
                status_code=exc.status_code,
            ) from exc
        # Messages does not follow redirects. A 3xx response cannot confirm the write.
        if not 200 <= resp.status_code < 300:
            raise CalDAVError(
                f"PUT {url} failed: HTTP {resp.status_code}",
                status_code=resp.status_code,
            )

    def apply_reply(
        self, ics_data, attendee_email, organizer_email=None, received_at=None
    ):
        """Apply an inbound iTIP REPLY to the stored event of the organizer.

        Only the ATTENDEE ``attendee_email``, the authenticated sender, changes.
        Its PARTSTAT comes from its own entry in the REPLY, so a crafted REPLY
        cannot change another attendee. When ``organizer_email`` is given, only
        a stored event with that ORGANIZER changes. Returns ``{"applied": bool,
        "reason": str}``. An expected no-op does not raise.

        An answer with a RECURRENCE-ID goes to that occurrence. When the
        occurrence has no exception, a new exception holds the answer. An
        answer without RECURRENCE-ID goes to the series. Unlike SabreDAV, it
        also goes to the exceptions that the reply does not name, see
        ``reply.apply_answers``.

        As SabreDAV does, it does not compare SEQUENCE or DTSTAMP. SabreDAV
        sends an update only to the attendees that a change affects, so a
        valid answer can have an older SEQUENCE. An answer to an older version
        of the event is applied too. RFC 5546 lets the organizer accept it.

        ``received_at`` is the time when the mailbox received the reply, in
        seconds. The task can retry an old reply after a newer one. The result
        is the same as in the order of arrival, see ``ReplyOrder``. When
        the newer replies hide the old reply, the reason is ``superseded``.

        It does not set ``SCHEDULE-AGENT=CLIENT`` on ORGANIZER. That parameter
        controls the messages from the server of an attendee (RFC 6638 §7.1),
        not the updates to attendees. It also stays in the stored event, and an
        attendee copy with it sends no REPLY for later answers.
        """
        reply, reason = parse_reply(ics_data, attendee_email)
        if reply is None:
            return {"applied": False, "reason": reason}

        reply = replace(
            reply, received_at=received_at, organizer=attendee_key(organizer_email)
        )

        reason = ReplyOutcome.NO_MATCHING_EVENT
        for calendar in self._organizer_calendars(reply.organizer):
            for resource_url, etag, stored_ics in self._find_by_uid(
                calendar["id"], reply.uid
            ):
                try:
                    stored = parse_ics(stored_ics)
                except UnsafeTimeZoneError:
                    reason = UNSAFE_TIME_ZONE
                    continue
                except Exception:  # pylint: disable=broad-exception-caught
                    logger.debug("Skipping unparseable stored event", exc_info=True)
                    continue
                # Only touch the copy the mailbox actually organizes — skip a
                # same-UID copy where it's merely an attendee, keep searching.
                if not self._is_reply_target(stored, reply):
                    continue
                return self._apply_reply_to_resource(resource_url, stored, etag, reply)

        if reason == UNSAFE_TIME_ZONE:
            logger.warning(
                "iTIP REPLY not applied: the time zone of the stored event is unsafe"
            )
        else:
            logger.info("No stored event matches iTIP REPLY UID %r", reply.uid)
        return {"applied": False, "reason": reason}

    def _organizer_calendars(self, organizer):
        """Return the writable calendars that can be of ``organizer``.

        An attendee of the event can also be a user of the mailbox. The server
        then puts a copy of the event in a calendar of that user, with the same
        UID and ORGANIZER. That copy is not the event of the organizer, so a
        calendar of another owner is left out. A calendar with no known owner
        stays, after the calendars of the organizer.
        """
        calendars = self.list_calendars(writable_only=True)
        if not organizer:
            return calendars
        owned, unknown = [], []
        for calendar in calendars:
            owner = attendee_key(calendar.get("owner_email"))
            if owner == organizer:
                owned.append(calendar)
            elif not owner:
                unknown.append(calendar)
        return owned + unknown

    @staticmethod
    def _is_reply_target(stored, reply):
        """Tell if ``stored`` is the event of the reply, with its organizer."""
        if not CalDAVService._event_has_uid(stored, reply.uid):
            return False
        organizer = reply.organizer
        return not organizer or CalDAVService._event_organizer(stored) == organizer

    @staticmethod
    def _event_organizer(cal):
        """Return the canonical address of the ORGANIZER of the first VEVENT."""
        for comp in cal.walk("VEVENT"):
            org = comp.get("ORGANIZER")
            if org is not None:
                return attendee_key(org)
        return ""

    def _apply_reply_to_resource(self, resource_url, stored, etag, reply):
        """Mutate ``stored`` for the reply and conditional-PUT to its resource.

        If-Match on ``etag`` guards the lost-update race (concurrent replies, or
        a reply racing the organizer's own edit). On 412 the resource is
        re-fetched and the mutation re-applied once. A second 412 raises
        CalDAVTransientError, so that the task tries again later.
        """
        if not etag:
            # The REPORT gave no ETag.
            stored, etag, reason = self._read_again(resource_url, reply)
            if reason:
                return {"applied": False, "reason": reason}
        saved = ReplyState.from_cache(cache.get(self._reply_order_key(reply)))
        try:
            return self._write_reply(resource_url, stored, etag, reply, saved)
        except CalDAVError as exc:
            if exc.status_code != 412:
                raise
        stored, etag, reason = self._read_again(resource_url, reply)
        if reason:
            return {"applied": False, "reason": reason}
        try:
            return self._write_reply(resource_url, stored, etag, reply, saved)
        except CalDAVError as exc:
            if exc.status_code != 412:
                raise
            # The reply lock does not stop the edits of a calendar
            # client. Do not lose the answer: try again later.
            raise CalDAVTransientError(
                "The event changes during the write", status_code=412
            ) from exc

    def _write_reply(self, resource_url, stored, etag, reply, saved):
        """Apply the reply to ``stored`` and write it with If-Match on ``etag``.

        ``saved`` is the state of the earlier replies. Raises CalDAVError when
        the write fails.
        """
        state_key = self._reply_order_key(reply)
        original = answers_by_key(stored, reply)
        state, outcomes = ReplyOrder(stored, reply).apply(saved)
        # A shared mailbox gets one apply task per user, and a relay can
        # deliver the same reply twice. Do not write an event when the
        # answers did not change: each write makes the server process it
        # for scheduling.
        if answers_by_key(stored, reply) == original:
            self._save_state(state_key, state and state.written())
            return {"applied": False, "reason": _no_change_reason(outcomes)}
        # The stored event comes from the organizer's calendar, not from the
        # email. Write it back whole. ``rebuild_for_storage`` is for untrusted
        # input: it removes alarms, attachments and X- properties.
        body = stored.to_ical().decode("utf-8")
        # The reply arrived, so it goes in the state also when the write
        # fails. The next reply then applies it.
        self._save_state(state_key, state)
        try:
            self._put_resource(resource_url, body, etag)
        except CalDAVError as exc:
            if exc.status_code == 404:
                raise _event_gone() from exc
            raise
        self._save_state(state_key, state and state.written())
        return {"applied": True, "reason": ReplyOutcome.APPLIED}

    def _reply_order_key(self, reply):
        return reply_order_key(self.url, reply.organizer, reply.uid, reply.attendee)

    def _read_again(self, resource_url, reply):
        """Read the event of the reply again, with its ETag.

        Returns ``(stored, etag, None)``, or ``(None, None, reason)`` when the
        event cannot take the reply. A write needs the ETag: a PUT without
        If-Match can lose a change of someone else.
        """
        ics, etag = self._get_resource(resource_url)
        if ics is None:
            raise _event_gone()
        if not etag:
            logger.warning(
                "No etag for %s; refusing unconditional iTIP write", resource_url
            )
            return None, None, ReplyOutcome.NO_ETAG
        try:
            stored = parse_ics(ics)
        except Exception:  # pylint: disable=broad-exception-caught
            return None, None, ReplyOutcome.CONCURRENT_MODIFICATION
        # The event can change after the REPORT.
        if not self._is_reply_target(stored, reply):
            return None, None, ReplyOutcome.NO_MATCHING_EVENT
        return stored, etag, None

    @staticmethod
    def _save_state(state_key, state):
        """Keep the state of the reply order for the deferral and the retries."""
        if state is not None:
            cache.set(state_key, state.to_cache(), reply_order_ttl())

    @staticmethod
    def _event_has_uid(cal, uid):
        for comp in cal.walk("VEVENT"):
            if str(comp.get("UID") or "") == uid:
                return True
        return False

    def _pick_calendar(self, calendar_id):
        """Resolve ``calendar_id`` to the matching calendar dict.

        Used by both add_event (needs the URL) and respond_to_event (also
        needs ``owner_email`` to know which identity the RSVP speaks for).
        Returns the full calendar dict from ``list_calendars(writable_only=True)``.
        """
        if calendar_id and not self._same_origin(calendar_id):
            raise CalDAVError(
                "Calendar URL host does not match the configured CalDAV server."
            )
        # Filter to writable calendars: PUT to a read-only share would fail
        # at the server anyway, and accepting a read-only id here turned
        # the writeability filter on the list endpoint into UX polish
        # rather than an enforced precondition. Now the two paths agree.
        calendars = self.list_calendars(writable_only=True)
        if not calendars:
            raise CalDAVError("No writable calendars available on this CalDAV server.")
        if calendar_id:
            for cal in calendars:
                if cal["id"] == calendar_id:
                    return cal
            raise CalDAVError("Calendar is not in this user's writable calendar list.")
        return calendars[0]

    def _pick_calendar_url(self, calendar_id):
        return self._pick_calendar(calendar_id)["id"]

    def _same_origin(self, candidate_url):
        """Whether ``candidate_url`` shares scheme + host + port with ``self.url``.

        Normalizes default ports so ``https://host/`` and
        ``https://host:443/`` compare equal — otherwise the SSRF guard
        falsely rejects legit deployments where the configured URL and
        server-returned hrefs disagree on whether to include the port.
        """
        cand = urlparse(candidate_url)
        base = urlparse(self.url)
        if not cand.scheme or not cand.hostname:
            return False
        defaults = {"http": 80, "https": 443}

        def _norm(parsed):
            scheme = parsed.scheme.lower()
            try:
                port = parsed.port
            except ValueError:
                # Malformed port (e.g. non-numeric) → treat as no match.
                return None
            return (scheme, parsed.hostname.lower(), port or defaults.get(scheme))

        return _norm(cand) is not None and _norm(cand) == _norm(base)

    @staticmethod
    def _event_url(calendar_url, uid):
        """Return the URL ``<uid>.ics`` in a calendar.

        It returns None for a UID that is not safe in a path. The UID can come
        from an email. A path separator, "..", CR, LF or NUL can move the URL
        out of the calendar collection.
        """
        if not uid or any(c in uid for c in "/\\\r\n\x00") or ".." in uid:
            return None
        return calendar_url.rstrip("/") + "/" + quote(uid, safe="") + ".ics"

    def _put_event(self, calendar_url, ics_data):
        uid = ""
        try:
            cal = parse_ics(ics_data)
            for comp in cal.walk("VEVENT"):
                uid = str(comp.get("UID") or "")
                break
        except Exception:  # pylint: disable=broad-exception-caught
            logger.debug("Could not extract UID from ICS, using random", exc_info=True)
        event_url = self._event_url(calendar_url, uid) or self._event_url(
            calendar_url, str(uuid.uuid4())
        )
        data = ics_data.encode("utf-8") if isinstance(ics_data, str) else ics_data
        self._request(
            "PUT",
            event_url,
            data=data,
            headers={"Content-Type": "text/calendar; charset=utf-8"},
        )

    @classmethod
    def from_channel(cls, channel):
        """Create a CalDAVService from a Channel model instance.

        TODO(caldav-per-channel): there is no DRF write path for this yet.
        ``ChannelSerializer.RESERVED_SETTINGS_KEYS`` rejects
        ``username``/``password`` in plaintext ``settings``, and
        ``encrypted_settings`` is not a serializer field — so the only
        way to provision per-mailbox CalDAV credentials today is via the
        Django admin / management commands / test factories. The code
        path is kept live so the test suite exercises it and so the
        future write path is a small, well-scoped change rather than a
        new feature.

        Reads non-secret config from ``channel.settings``:
          - ``url`` — CalDAV server URL.
        Reads secrets from ``channel.encrypted_settings``:
          - ``username`` — Basic Auth user.
          - ``password`` — Basic Auth password.

        Storing credentials in ``settings`` (the plaintext JSONField) is
        rejected at the serializer layer; the secrets MUST live in
        ``encrypted_settings`` so a DB read does not surface them.
        """
        settings = channel.settings or {}
        if isinstance(channel.encrypted_settings, UnreadableValue):
            raise ValueError("CalDAV channel has unreadable credentials.")
        secrets = channel.encrypted_settings or {}
        url = settings.get("url")
        if not url:
            raise ValueError("CalDAV channel is missing 'url' in settings.")
        # Per-channel URLs are user-supplied (channel configured by a
        # mailbox admin via Django admin). Opt into the SSRF-pinned
        # session: ``validate_hostname`` at session-creation time rejects
        # private/loopback/metadata IPs, and the ``SSRFProtectedAdapter``
        # pins the resolved IP per request to defeat DNS-rebinding —
        # neither check applies to ``from_instance_config`` because
        # operator-supplied env vars are trusted (they may legitimately
        # point at a private CalDAV instance on the same network).
        return cls(
            url=url,
            username=secrets.get("username") or "",
            password=secrets.get("password") or "",
            ssrf_protect=True,
        )

    @classmethod
    def from_instance_config(cls, username):
        """Create a CalDAVService from the deployment-default CalDAV config.

        Used when no per-mailbox Channel overrides the integration (users
        can point a Channel at any CalDAV provider; see
        ``from_channel_or_instance``).

        Authenticates with HTTP Basic Auth: ``username`` is the requesting
        user's *OIDC identity email* (``User.email``) — NOT the mailbox
        address. The companion CalDAV provider (suitenumerique/calendars)
        keys principals on the OIDC email claim, and provisions a
        principal on first request, so the right addressing identity is
        the human's OIDC email even when they are acting on a mailbox
        whose ``local_part@domain.name`` differs.

        The password is the single ``CALDAV_DEFAULT_PASSWORD`` value — at
        the protocol level it is just an HTTP Basic password, but the same
        value is sent for every user, so it effectively authenticates
        messages-as-a-service rather than any individual user.

        Trust model: see the comment block on ``CALDAV_DEFAULT_PASSWORD``
        in ``messages/settings.py``. In short: the CalDAV server trusts
        whichever email messages claims to act as, so the load-bearing
        safety property is that the OIDC identity provider does not let
        one human assert another human's email claim.
        """
        url = django_settings.CALDAV_DEFAULT_URL
        password = django_settings.CALDAV_DEFAULT_PASSWORD
        if not url or not password:
            raise ValueError(
                "Instance-level CalDAV is not configured "
                "(CALDAV_DEFAULT_URL and CALDAV_DEFAULT_PASSWORD are required)."
            )
        return cls(url=url, username=username, password=password)

    @classmethod
    def from_channel_or_instance(cls, channel, username):
        """Prefer a per-mailbox Channel, falling back to the default config.

        The per-mailbox path lets users override the integration to point
        at a CalDAV provider of their choice with credentials they own.
        The default path (``CALDAV_DEFAULT_*`` env vars) is the
        deployment-wide fallback — see ``from_instance_config`` for its
        trust model.

        ``username`` is the requesting user's OIDC identity email; it is
        only used by the default path (per-channel credentials are
        self-contained). See ``from_instance_config`` for why it must
        be the OIDC email rather than the mailbox address.
        Returns None if neither is available.
        """
        # TODO(caldav-per-channel): no DRF write path exists for CalDAV
        # channels yet (see ``from_channel``). In practice this branch is
        # only reached via admin/management/factory-provisioned rows.
        if channel:
            return cls.from_channel(channel)

        if (
            django_settings.CALDAV_DEFAULT_URL
            and django_settings.CALDAV_DEFAULT_PASSWORD
        ):
            return cls.from_instance_config(username)

        return None
