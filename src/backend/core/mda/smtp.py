"""Standalone SMTP client for sending emails, with support for SOCKS5 proxies."""

import logging
import smtplib
import ssl
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

import socks

from core.mda.addresses import needs_smtputf8


@dataclass(frozen=True)
class SmtpProxy:
    """SOCKS5 proxy + EHLO identity to use when sending."""

    host: str
    port: int
    username: Optional[str] = None
    password: Optional[str] = None
    sender_hostname: Optional[str] = None


logger = logging.getLogger(__name__)

# A whole reply, all its lines included. The longest are EHLO's, of a few
# hundred bytes.
MAX_REPLY_BYTES = 100_000


def create_proxied_socket(
    proxy_host,
    proxy_port,
    target_host,
    target_port,
    username=None,
    password=None,
    timeout=None,
):
    """Create a socket connected through a SOCKS proxy"""
    proxy = socks.socksocket()
    if type(timeout) in {int, float}:
        proxy.settimeout(timeout)
    proxy.set_proxy(
        socks.PROXY_TYPE_SOCKS5,
        proxy_host,
        proxy_port,
        rdns=False,  # we are fine with local hostname resolution
        username=username,
        password=password,
    )
    proxy.connect((target_host, target_port))

    return proxy


class _ReplyReader:
    """What smtplib reads replies from.

    smtplib bounds each line of a reply and the wait for each read only: a
    server could send lines without end, or a byte at a time. Here a whole
    reply is bounded, and must come within the socket's timeout.
    """

    def __init__(self, sock):
        self._sock = sock
        self._buffer = b""
        self._left = 0
        self._deadline = None

    def start_reply(self):
        """Called before the first line of each reply."""
        self._left = MAX_REPLY_BYTES
        timeout = self._sock.gettimeout()
        self._deadline = None if timeout is None else time.monotonic() + timeout

    def readline(self, limit):
        """A line, or its first ``limit`` bytes. ``OSError`` past the bounds."""
        timeout = self._sock.gettimeout()
        try:
            while b"\n" not in self._buffer and len(self._buffer) < limit:
                if self._deadline is not None:
                    left = self._deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError("timed out")
                    self._sock.settimeout(left)
                data = self._sock.recv(limit)
                if not data:
                    break
                self._left -= len(data)
                if self._left < 0:
                    raise OSError("reply too long")
                self._buffer += data
        finally:
            self._sock.settimeout(timeout)
        end = min(self._buffer.find(b"\n") + 1 or limit, limit)
        line, self._buffer = self._buffer[:end], self._buffer[end:]
        return line

    def close(self):
        """Nothing to close: smtplib closes the socket itself."""


class ProxySMTP(smtplib.SMTP):
    """SMTP client that connects through a SOCKS5 proxy with support for nested SSL."""

    def __init__(self, host, port, *args, **kwargs):
        self.proxy_host = kwargs.pop("proxy_host", None)
        self.proxy_port = kwargs.pop("proxy_port", None)
        self.proxy_username = kwargs.pop("proxy_username", None)
        self.proxy_password = kwargs.pop("proxy_password", None)

        super().__init__(host, port, *args, **kwargs)

    def getreply(self):
        """Read a reply, within the bounds of `_ReplyReader`."""
        # None on a new connection, and again once STARTTLS wrapped the socket.
        if self.file is None:
            self.file = _ReplyReader(self.sock)
        self.file.start_reply()
        return super().getreply()

    def _get_socket(self, host, port, timeout):
        """
        Get a socket connection, either direct or through SOCKS5 proxy.

        Args:
            host: Target SMTP hostname
            port: Target SMTP port
            timeout: Connection timeout

        Returns:
            Socket connection to the target host
        """
        if self.proxy_host is None:
            return super()._get_socket(host, port, timeout)

        if timeout is not None and not timeout:
            raise ValueError("Non-blocking socket (timeout=0) is not supported")
        if self.debuglevel > 0:
            self._print_debug("connect: to", (host, port), self.source_address)

        return create_proxied_socket(
            self.proxy_host,
            self.proxy_port,
            host,
            port,
            self.proxy_username,
            self.proxy_password,
            timeout,
        )


def _header_block(message_content: bytes) -> bytes:
    """Return everything before the first blank line.

    Whichever separator comes *first* wins. Preferring CRLFCRLF would read
    an LF-separated message (which a caller-supplied raw MIME body may well
    be) as all-headers up to the first CRLFCRLF inside its body, dragging
    body bytes into the header check.

    A message with no blank line at all is treated as all headers, which
    only ever errs toward requiring more of the next hop.
    """
    cut = min(
        (
            index
            for index in (
                message_content.find(b"\r\n\r\n"),
                message_content.find(b"\n\n"),
            )
            if index != -1
        ),
        default=-1,
    )
    return message_content if cut == -1 else message_content[:cut]


def _build_tls_context(level: str) -> ssl.SSLContext:
    """Build an SSL context matching Postfix's smtp_tls_security_level semantics.

    "secure" performs full PKI verification (CA chain + hostname). "may" creates
    an unverified context: many public MXes serve mismatched or self-signed
    certs, and rejecting them would just push delivery to cleartext anyway.
    """
    ctx = ssl.create_default_context()
    if level != "secure":
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def _starttls_upgrade(
    client: "ProxySMTP", level: str, sender_hostname: Optional[str]
) -> Optional[str]:
    """Run the STARTTLS dance, with policy-aware fallback.

    Returns None on success (or when policy allows continuing in cleartext),
    the sentinel ``"fallback"`` to ask the caller to retry the whole session
    without TLS (``may`` only), or an error string to defer delivery.
    """
    if level == "none":
        return None
    if not client.has_extn("starttls"):
        if level == "secure":
            return (
                "STARTTLS not advertised by server "
                "(required by smtp_tls_security_level=secure)"
            )
        return None
    try:
        code, msg = client.starttls(context=_build_tls_context(level))
        logger.debug("SMTP: STARTTLS response: %s %s", code, msg)
        if not 200 <= code <= 299:
            raise RuntimeError(f"STARTTLS rejected: {code} {msg}")
        code, msg = client.ehlo(sender_hostname)
        logger.debug("SMTP: EHLO2 response: %s %s", code, msg)
        if not 200 <= code <= 299:
            raise RuntimeError(f"EHLO after STARTTLS failed: {code} {msg}")
        return None
    except Exception as e:  # pylint: disable=broad-exception-caught
        if level == "may":
            logger.warning(
                "SMTP: STARTTLS failed: %s, falling back to unencrypted socket", e
            )
            return "fallback"
        logger.error("SMTP: Failed to send email with TLS: %s", e, exc_info=True)
        return "Failed to send email with TLS"


# pylint: disable=too-many-arguments
def send_smtp_mail(
    smtp_host: str,
    smtp_port: int,
    envelope_from: str,
    recipient_emails: set[str],
    message_content: bytes,
    smtp_username: Optional[str] = None,
    smtp_password: Optional[str] = None,
    timeout: int = 60,
    proxy: Optional[SmtpProxy] = None,
    smtp_ip: Optional[str] = None,
    smtp_tls_security_level: Optional[str] = "may",
) -> Dict[str, Any]:
    """
    Send an email via SMTP.

    Args:
        smtp_host: SMTP server hostname
        smtp_ip: SMTP server IP address (optional)
        smtp_port: SMTP server port
        envelope_from: Sender email address
        recipient_emails: Set of recipient email addresses
        message_content: Raw email message (bytes)
        smtp_username: SMTP username (optional)
        smtp_password: SMTP password (optional)
        timeout: Connection timeout in seconds
        proxy: Optional SOCKS5 proxy and local hostname to present in EHLO/HELO
        smtp_tls_security_level: SMTP TLS security level ("none", "may", "secure")

    Returns:
        Dict mapping recipient emails to delivery status with retry flag:
        {
            "recipient@example.com": {
                "delivered": bool,
                "error": str (if not delivered),
                "retry": bool (whether to retry if not delivered)
            }
        }
    """
    statuses = {}
    sender_hostname = proxy.sender_hostname if proxy else None
    proxy_host = proxy.host if proxy else None

    def error_for_all_recipients(error: str, retry: bool) -> Dict[str, Any]:
        return {
            email: {
                "delivered": False,
                "error": error,
                "retry": retry,
                "smtp_host": smtp_host,
                "proxy_host": proxy_host,
            }
            for email in recipient_emails
        }

    client = ProxySMTP(
        host=None,
        port=None,
        timeout=timeout,
        proxy_host=proxy_host,
        proxy_port=proxy.port if proxy else None,
        proxy_username=proxy.username if proxy else None,
        proxy_password=proxy.password if proxy else None,
        local_hostname=sender_hostname,
    )

    def _quit():
        """Close the connection, sending a QUIT command to be polite but ignoring any errors"""
        try:
            client.quit()
        except Exception as e:  # pylint: disable=broad-exception-caught
            logger.debug("SMTP: QUIT failed %s", e)

    try:
        client._host = smtp_host  # noqa: SLF001 # pylint: disable=protected-access,attribute-defined-outside-init
        (code, msg) = client.connect(smtp_ip or smtp_host, smtp_port)
        logger.debug(
            "SMTP: connected to %s:%s (%s %s)", smtp_host, smtp_port, code, msg
        )
        if code != 220:
            _quit()
            return error_for_all_recipients(f"Connection failed: {code} {msg}", True)

        logger.debug("SMTP: connected to %s:%s (%s)", smtp_host, smtp_port, msg)

        (code, msg) = client.ehlo(sender_hostname)
        logger.debug("SMTP: EHLO response: %s %s", code, msg)

        if not 200 <= code <= 299:
            (code, msg) = client.helo(sender_hostname)
            logger.debug("SMTP: HELO response: %s %s", code, msg)
            if not 200 <= code <= 299:
                _quit()
                return error_for_all_recipients(f"HELO failed: {code} {msg}", True)

        tls_result = _starttls_upgrade(client, smtp_tls_security_level, sender_hostname)
        if tls_result == "fallback":
            _quit()
            return send_smtp_mail(
                smtp_host=smtp_host,
                smtp_ip=smtp_ip,
                smtp_port=smtp_port,
                envelope_from=envelope_from,
                recipient_emails=recipient_emails,
                message_content=message_content,
                smtp_username=smtp_username,
                smtp_password=smtp_password,
                timeout=timeout,
                proxy=proxy,
                smtp_tls_security_level="none",
            )
        if tls_result is not None:
            _quit()
            return error_for_all_recipients(tls_result, True)

        if smtp_username and smtp_password:
            # No SMTP AUTH at level "none": an explicit config, or the cleartext
            # retry after a failed STARTTLS at level "may". At "may", a server
            # that does not offer STARTTLS (or an attacker hiding the offer)
            # still gets the credentials in cleartext: only "secure" prevents it.
            if smtp_tls_security_level == "none":
                _quit()
                logger.error(
                    "SMTP: refusing AUTH for user '%s' over unencrypted "
                    "connection to %s:%s (TLS unavailable or disabled)",
                    smtp_username,
                    smtp_host,
                    smtp_port,
                )
                return error_for_all_recipients(
                    "SMTP AUTH blocked: connection is not TLS-encrypted", True
                )
            try:
                client.login(smtp_username, smtp_password)
            except smtplib.SMTPAuthenticationError as auth_err:
                _quit()
                logger.error(
                    "SMTP auth failed for user '%s': %s",
                    smtp_username,
                    auth_err,
                    exc_info=True,
                )
                return error_for_all_recipients("SMTP auth failed", True)

    except Exception as e:  # pylint: disable=broad-exception-caught
        _quit()
        return error_for_all_recipients(str(e), True)

    # At this stage, we now have a connected, valid SMTP session.
    # Start trying to deliver the message.

    # RFC 6531 is required when an envelope address has a non-ASCII local
    # part, or when the headers are non-ASCII (RFC 6532). Headers, not the
    # whole message: an 8-bit body needs only 8BITMIME.
    header_block = _header_block(message_content)
    eai_recipients = sorted(
        email for email in recipient_emails if needs_smtputf8(email)
    )
    requires_smtputf8 = (
        bool(eai_recipients)
        or needs_smtputf8(envelope_from)
        or not header_block.isascii()
    )

    if requires_smtputf8 and not client.has_extn("smtputf8"):
        # One signed copy per message and no downgrade (RFC 6530 defines
        # none), so every recipient of this transaction fails, ASCII ones
        # included. Permanent: the extension won't appear on a later attempt.
        logger.warning(
            "SMTP: %s does not advertise SMTPUTF8 (%d EAI recipient(s))",
            smtp_host,
            len(eai_recipients),
        )
        _quit()
        return error_for_all_recipients(
            f"The receiving mail server ({smtp_host}) does not support "
            "internationalized email addresses (SMTPUTF8, RFC 6531), which "
            "is required to deliver this message",
            False,
        )

    mail_options = []
    if requires_smtputf8:
        mail_options.append("SMTPUTF8")
    # An 8-bit body on a host that doesn't advertise 8BITMIME is still sent,
    # undeclared: recoding it to quoted-printable would invalidate the DKIM
    # signature already applied. Only reachable from the raw submit path —
    # our composer emits 8-bit only under SMTPUTF8.
    if not message_content.isascii() and client.has_extn("8bitmime"):
        mail_options.append("BODY=8BITMIME")

    try:
        recipient_errors = client.sendmail(
            envelope_from, recipient_emails, message_content, mail_options
        )
    except smtplib.SMTPSenderRefused as e:
        return error_for_all_recipients(
            f"Sender refused: {e.smtp_code} {e.smtp_error}", 400 <= e.smtp_code <= 499
        )
    except smtplib.SMTPDataError as e:
        return error_for_all_recipients(
            f"Data error: {e.smtp_code} {e.smtp_error}", 400 <= e.smtp_code <= 499
        )
    except smtplib.SMTPRecipientsRefused as e:
        _quit()
        for recipient, code_msg in e.recipients.items():
            statuses[recipient] = {
                "delivered": False,
                "error": f"Recipient refused: {code_msg[0]} {code_msg[1]}",  # (code, msg)
                "retry": 400 <= code_msg[0] <= 499,
                "smtp_host": smtp_host,
                "proxy_host": proxy_host,
            }
        return statuses
    except Exception as e:  # pylint: disable=broad-exception-caught
        _quit()
        return error_for_all_recipients(str(e), True)

    _quit()

    logger.info(
        "Sent message via SMTP to %s. Response: %s",
        recipient_emails,
        recipient_errors,
    )

    for recipient_email in recipient_emails:
        if recipient_email not in recipient_errors:
            statuses[recipient_email] = {
                "delivered": True,
                "smtp_host": smtp_host,
                "proxy_host": proxy_host,
            }
        else:
            code_msg = recipient_errors[recipient_email]
            statuses[recipient_email] = {
                "delivered": False,
                "error": f"Recipient refused: {code_msg[0]} {code_msg[1]}",  # (code, msg)
                "retry": 400 <= code_msg[0] <= 499,
                "smtp_host": smtp_host,
                "proxy_host": proxy_host,
            }

    return statuses
