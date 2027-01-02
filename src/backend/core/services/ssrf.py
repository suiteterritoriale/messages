"""Server-Side Request Forgery (SSRF) protections.

Shared across features that take user-supplied network destinations (image
proxy, IMAP import, etc.). Provides a hostname/IP validator plus an HTTP
session with IP pinning to defeat DNS-rebinding (TOCTOU) attacks.
"""

import ipaddress
import socket
import time
from urllib.parse import urljoin, urlparse, urlunparse

from django.conf import settings

import idna
import requests

from core.services.total_timeout import TotalTimeoutAdapter

CLOUD_METADATA_IPS = frozenset({"169.254.169.254", "fd00:ec2::254"})

MAX_REDIRECTS = 5
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})


class SSRFValidationError(Exception):
    """Raised when a URL or hostname fails SSRF validation."""


class SSRFResolutionError(SSRFValidationError):
    """Raised when a hostname cannot be resolved.

    Unlike a blocked address, this may be transient (DNS outage): callers
    that retry can tell the two apart.
    """


def is_allowlisted_host(hostname: str) -> bool:
    """Return True if ``hostname`` is on the operator SSRF allowlist.

    ``settings.SSRF_ALLOWED_HOSTS`` holds exact, case-insensitive hostnames
    that a deployment trusts even though they resolve to a private/internal
    address (e.g. app-to-app traffic on a PaaS internal overlay). Matching a
    host here bypasses the ``_check_ip`` range checks — so keep the list
    narrow.
    """
    if not hostname:
        return False
    allowed = {h.lower() for h in settings.SSRF_ALLOWED_HOSTS}
    return hostname.lower() in allowed


def _check_ip(ip_addr: ipaddress._BaseAddress, hostname: str) -> None:
    # Check specific categories before is_private: in Python's ipaddress
    # module, loopback/link-local/etc. are subsets of is_private, so checking
    # is_private first would mask the more informative error.
    if str(ip_addr) in CLOUD_METADATA_IPS:
        raise SSRFValidationError(f"{hostname} resolves to cloud metadata endpoint")
    if ip_addr.is_loopback:
        raise SSRFValidationError(f"{hostname} resolves to loopback address")
    if ip_addr.is_link_local:
        raise SSRFValidationError(f"{hostname} resolves to link-local address")
    if ip_addr.is_multicast:
        raise SSRFValidationError(f"{hostname} resolves to multicast address")
    if ip_addr.is_reserved:
        raise SSRFValidationError(f"{hostname} resolves to reserved address")
    if ip_addr.is_private:
        raise SSRFValidationError(f"{hostname} resolves to private IP address")
    # Catch-all for anything not globally routable that the specific checks
    # above miss — notably shared address space / CGNAT (100.64.0.0/10), which
    # is neither is_private nor is_reserved in Python's ipaddress module.
    if not ip_addr.is_global:
        raise SSRFValidationError(f"{hostname} resolves to non-global address")


def assert_public_ip(ip: str, hostname: str = "") -> None:
    """Raise ``SSRFValidationError`` unless ``ip`` is a public address.

    Companion to ``validate_hostname`` for callers that have *already*
    resolved a destination to a concrete IP and dial that exact IP — e.g.
    outbound SMTP, which pins an MX host's A record and connects to it
    directly (so there is no DNS-rebinding window to defend, only the IP to
    vet). Blocks loopback / link-local / multicast / reserved / private
    ranges and the cloud-metadata endpoints, plus a final ``is_global``
    catch-all (see ``_check_ip``) that rejects any remaining non-globally-
    routable address — notably CGNAT / shared address space (100.64.0.0/10),
    which is neither ``is_private`` nor ``is_reserved`` in Python's ipaddress.
    """
    try:
        ip_addr = ipaddress.ip_address(ip)
    except ValueError as exc:
        raise SSRFValidationError(f"Invalid IP address {ip!r}") from exc
    _check_ip(ip_addr, hostname or ip)


def validate_hostname(hostname: str, *, allow_ip_literal: bool = False) -> list[str]:
    """Resolve hostname and reject private/internal/metadata addresses.

    Args:
        hostname: A hostname or, when allow_ip_literal=True, an IP literal.
        allow_ip_literal: If False (default), IP literals are rejected outright —
            legitimate services use domain names. If True, public IP literals
            are accepted (used for IMAP where customers may supply raw IPs).

    Returns:
        List of validated IP addresses the hostname resolves to.

    Raises:
        SSRFValidationError: If the hostname/IP resolves to a blocked address.
    """
    if not hostname:
        raise SSRFValidationError("Invalid hostname (missing)")

    # An operator-trusted host skips the IP-range checks below, but we still
    # resolve it: callers (IP-pinning session) need a concrete IP, and a name
    # that doesn't resolve should still fail rather than silently pass.
    allowlisted = is_allowlisted_host(hostname)

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None

    if ip is not None:
        if not allow_ip_literal:
            raise SSRFValidationError(
                "IP addresses are not allowed (domain name required)"
            )
        if not allowlisted:
            _check_ip(ip, hostname)
        return [str(ip)]

    try:
        addr_info = socket.getaddrinfo(
            hostname, None, socket.AF_UNSPEC, socket.SOCK_STREAM
        )
    except socket.gaierror as exc:
        raise SSRFResolutionError("Unable to resolve hostname") from exc
    except ValueError as exc:
        # An empty or too long label.
        raise SSRFValidationError("Invalid hostname") from exc

    valid_ips: list[str] = []
    for _, _, _, _, sockaddr in addr_info:
        ip_str = sockaddr[0]
        try:
            ip_addr = ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise SSRFValidationError("Invalid IP address in DNS response") from exc
        if not allowlisted:
            _check_ip(ip_addr, hostname)
        valid_ips.append(ip_str)

    if not valid_ips:
        raise SSRFValidationError("No valid IP addresses found")

    return valid_ips


class SSRFProtectedAdapter(TotalTimeoutAdapter):
    """Adapter that pins the connection to a pre-validated IP.

    Prevents TOCTOU DNS rebinding by:
    1. Connecting to the IP address that was validated (no re-resolving DNS).
    2. Verifying TLS certificates against the original hostname (for HTTPS).
    3. Setting the Host header correctly for virtual hosting.
    """

    def __init__(
        self,
        dest_ip: str,
        dest_port: int,
        original_hostname: str,
        original_scheme: str,
        **kwargs,
    ):
        self.dest_ip = dest_ip
        self.dest_port = dest_port
        self.original_hostname = original_hostname
        self.original_scheme = original_scheme
        super().__init__(**kwargs)

    def init_poolmanager(self, connections, maxsize, block=False, **pool_kwargs):
        if self.original_scheme == "https":
            pool_kwargs["assert_hostname"] = self.original_hostname
            pool_kwargs["server_hostname"] = self.original_hostname
        super().init_poolmanager(connections, maxsize, block, **pool_kwargs)

    def send(
        self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None
    ):
        parsed = urlparse(request.url)

        if ":" in self.dest_ip:
            ip_netloc = f"[{self.dest_ip}]:{self.dest_port}"
        else:
            ip_netloc = f"{self.dest_ip}:{self.dest_port}"

        request.url = urlunparse(
            (
                parsed.scheme,
                ip_netloc,
                parsed.path,
                parsed.params,
                parsed.query,
                parsed.fragment,
            )
        )

        if parsed.port and parsed.port not in (80, 443):
            request.headers["Host"] = f"{self.original_hostname}:{parsed.port}"
        else:
            request.headers["Host"] = self.original_hostname

        return super().send(
            request,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
        )


class NoRedirectSession(requests.Session):
    """A Session that leaves the redirects alone.

    With ``allow_redirects=False``, Requests still prepares the next request,
    and for that loads the whole body of the redirect, even with ``stream``.
    """

    def get_redirect_target(self, resp):
        return None


class SSRFSafeSession:
    """HTTP Session with built-in SSRF protection.

    1. Validates URL scheme (only http/https allowed).
    2. Blocks direct IP addresses (legitimate services use domain names).
    3. Resolves hostnames and blocks private/internal IPs.
    4. Pins resolved IPs to prevent DNS rebinding attacks (TOCTOU).

    Usage:
        try:
            response = SSRFSafeSession().get("https://example.com/image.png", timeout=10)
        except SSRFValidationError:
            # URL was blocked for security reasons
            pass

    ``allowed_ports``, when given, restricts the destination port of every
    hop, redirects included.

    The read timeout is the limit of the whole exchange: redirects, sending,
    headers and body.
    """

    def __init__(self, allowed_ports: frozenset[int] | None = None):
        self.allowed_ports = allowed_ports

    def _validate_and_unpack(self, url: str) -> tuple[str, str, str, int]:
        """Validate a URL and return (validated_ip, hostname, scheme, port).

        Raises:
            SSRFValidationError: If the URL is unsafe.
        """
        try:
            parsed = urlparse(url)
            hostname = parsed.hostname
            if hostname and not hostname.isascii():
                # As requests writes it in the URL.
                hostname = idna.encode(hostname, uts46=True).decode("ascii")
        except ValueError as exc:
            raise SSRFValidationError("Invalid URL") from exc
        if parsed.scheme not in {"http", "https"}:
            raise SSRFValidationError("Invalid URL scheme (only http/https allowed)")
        if not hostname:
            raise SSRFValidationError("Invalid URL (missing hostname)")

        try:
            explicit_port = parsed.port
        except ValueError as exc:
            raise SSRFValidationError("Invalid URL port") from exc
        if explicit_port:
            port = explicit_port
        elif parsed.scheme == "http":
            port = 80
        else:
            port = 443
        if self.allowed_ports is not None and port not in self.allowed_ports:
            raise SSRFValidationError(f"Port {port} is not allowed")

        valid_ips = validate_hostname(hostname, allow_ip_literal=False)

        return valid_ips[0], hostname, parsed.scheme, port

    def _pinned_session(
        self, url: str, deadline: float
    ) -> tuple[requests.Session, str]:
        """Return an SSRF-pinned Session bound to ``url``'s validated IP."""
        validated_ip, hostname, scheme, port = self._validate_and_unpack(url)
        session = NoRedirectSession()
        adapter = SSRFProtectedAdapter(
            dest_ip=validated_ip,
            dest_port=port,
            original_hostname=hostname,
            original_scheme=scheme,
        )
        adapter.deadline = deadline
        session.mount("http://", adapter)
        session.mount("https://", adapter)
        return session, hostname

    def _request_with_redirects(
        self, method: str, url: str, timeout: int, **kwargs
    ) -> requests.Response:
        """Issue ``method`` to ``url``, following redirects manually with
        per-hop SSRF validation.

        Redirects are followed up to MAX_REDIRECTS hops. Each Location URL is
        re-validated and re-pinned from scratch, so an attacker-controlled
        server cannot redirect to an internal address or a different private
        target on a later hop. The HTTP method is preserved across hops (we
        re-issue the same verb rather than downgrading a 30x to GET), so a
        POST body reaches the final, validated destination intact.

        ``kwargs`` (including any ``Authorization`` header and the POST body)
        are re-sent verbatim on every hop, so a cross-host redirect forwards
        the caller's credentials + payload to the redirect target. This is
        intentional for webhook delivery — a receiver that 3xx-redirects (LB /
        canonicaliser) must still get the signed body and its auth — and safe
        because every hop is SSRF-validated to a public host and an HTTPS→HTTP
        downgrade is refused. Callers that must not leak credentials across
        hosts should not send a bearer credential through this session.

        ``method`` is the lowercase session method name (``"get"`` /
        ``"post"``) — we call that bound method directly rather than
        ``Session.request`` so each verb keeps a distinct, individually
        mockable entry point.
        """
        # We always handle redirects ourselves — strip any caller override so
        # the underlying requests session never follows a redirect unchecked.
        kwargs.pop("allow_redirects", None)

        read_timeout = timeout[1] if isinstance(timeout, tuple) else timeout
        deadline = time.monotonic() + read_timeout
        current_url = url
        for _ in range(MAX_REDIRECTS + 1):
            session, _ = self._pinned_session(current_url, deadline)

            response = getattr(session, method)(
                current_url, timeout=timeout, allow_redirects=False, **kwargs
            )

            if response.status_code not in REDIRECT_STATUS_CODES:
                return response

            location = response.headers.get("Location")
            if not location:
                # Redirect without a Location — hand the response back unchanged.
                return response

            try:
                # http.client reads the headers as latin-1, a URL is in UTF-8.
                location = location.encode("latin-1").decode("utf-8")
                next_url = urljoin(current_url, location)
            except ValueError as exc:
                response.close()
                raise requests.exceptions.InvalidURL("Invalid redirect") from exc
            # Refuse an HTTPS→HTTP downgrade: a redirect must not silently drop
            # the connection from TLS to cleartext. Same-scheme or an HTTP→HTTPS
            # upgrade is fine.
            if (
                urlparse(current_url).scheme == "https"
                and urlparse(next_url).scheme == "http"
            ):
                response.close()
                raise SSRFValidationError(
                    "Refusing to follow HTTPS→HTTP redirect downgrade"
                )
            response.close()
            current_url = next_url

        raise SSRFValidationError(f"Too many redirects (max {MAX_REDIRECTS})")

    def get(self, url: str, timeout: int, **kwargs) -> requests.Response:
        """Perform a safe HTTP GET with per-hop SSRF validation on redirects."""
        return self._request_with_redirects("get", url, timeout, **kwargs)

    def post(self, url: str, timeout: int, **kwargs) -> requests.Response:
        """Perform a safe HTTP POST with per-hop SSRF validation on redirects.

        Redirects are followed — re-validating and re-pinning each hop — and
        the POST is re-issued (method + body preserved) to the validated
        Location, so a webhook endpoint that 3xx-redirects (e.g. behind a
        load balancer or URL canonicaliser) still receives the signed
        payload. The signature is computed over the body, which is unchanged
        across hops, so it stays valid at the final destination. We never
        downgrade to GET — silently dropping the body would surprise the
        caller and defeat the delivery.
        """
        return self._request_with_redirects("post", url, timeout, **kwargs)
