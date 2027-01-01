"""Tests of the total time limit of outgoing HTTP requests."""

# pylint: disable=protected-access

import socket
import ssl
import threading
import time
from datetime import UTC, datetime, timedelta
from unittest import mock

import pytest
import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from core.services import ssrf
from core.services.calendar import service as caldav
from core.services.total_timeout import TotalTimeoutAdapter

LIMIT = 0.6
# The servers below last 5 s.
TOO_LONG = 2.5
HEAD = b"HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n"


@pytest.fixture(name="tls", scope="module")
def fixture_tls(tmp_path_factory):
    """Return the context of a server with a self-signed certificate."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.now(UTC)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    path = tmp_path_factory.mktemp("tls") / "server.pem"
    path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        + certificate.public_bytes(serialization.Encoding.PEM)
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(path)
    return context


@pytest.fixture(name="serve")
def fixture_serve():
    """Start servers that run ``script`` on each connection."""
    listeners = []

    def start(script, tls=None):
        listener = socket.create_server(("127.0.0.1", 0))
        listeners.append(listener)

        def run():
            while True:
                try:
                    conn, _ = listener.accept()
                except OSError:
                    return
                try:
                    if tls:
                        conn = tls.wrap_socket(conn, server_side=True)
                    with conn:
                        script(conn)
                except OSError:
                    pass

        threading.Thread(target=run, daemon=True).start()
        scheme = "https" if tls else "http"
        return f"{scheme}://127.0.0.1:{listener.getsockname()[1]}/"

    yield start
    for listener in listeners:
        listener.close()


def _drip(conn, data):
    for byte in data:
        conn.sendall(bytes([byte]))
        time.sleep(0.05)


def _slow_headers(conn):
    conn.recv(65536)
    _drip(conn, b"HTTP/1.1 200 OK\r\n" + b"X-A: b\r\n" * 10)


def _slow_body(conn):
    conn.recv(65536)
    conn.sendall(HEAD % 100)
    _drip(conn, b"x" * 100)


def _slow_to_read(conn):
    for _ in range(250):
        conn.recv(65536)
        time.sleep(0.02)


def _session():
    session = requests.Session()
    session.mount("http://", TotalTimeoutAdapter())
    session.mount("https://", TotalTimeoutAdapter())
    session.verify = False
    return session


@pytest.mark.filterwarnings("ignore:Unverified HTTPS request")
@pytest.mark.parametrize("secure", [False, True])
@pytest.mark.parametrize(
    "script,parts",
    [(_slow_headers, 1), (_slow_body, 1), (_slow_to_read, 400)],
)
def test_a_slow_server_does_not_hold_the_request(serve, tls, script, parts, secure):
    """No single read or write reaches the timeout: only their total does."""
    url = serve(script, tls if secure else None)
    start = time.monotonic()
    with pytest.raises(requests.RequestException):
        _session().post(url, data=iter([b"x" * 65536] * parts), timeout=LIMIT)
    assert LIMIT <= time.monotonic() - start < TOO_LONG


@pytest.mark.filterwarnings("ignore:Unverified HTTPS request")
@pytest.mark.parametrize("secure", [False, True])
def test_reads_whole_answers_on_one_connection(serve, tls, secure):
    """Bodies sent and received are whole, and the connection is used again."""
    connections = []

    def script(conn):
        connections.append(conn)
        for _ in range(2):
            request = b""
            while b"\r\n\r\n" not in request:
                request += conn.recv(65536)
            head, body = request.split(b"\r\n\r\n", 1)
            size = int(head.lower().split(b"content-length: ")[1].split(b"\r\n")[0])
            while len(body) < size:
                body += conn.recv(65536)
            conn.sendall(HEAD % size + body)

    url = serve(script, tls if secure else None)
    session = _session()
    data = bytes(range(256)) * 1000
    for _ in range(2):
        assert session.post(url, data=data, timeout=5).content == data
    assert len(connections) == 1


def test_an_answer_that_ends_with_its_connection(serve):
    """The body is read after urllib3 let go of the connection."""

    def script(conn):
        conn.recv(65536)
        conn.sendall(b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhello")

    response = _session().get(serve(script), timeout=5, stream=True)
    assert response.content == b"hello"


def test_redirects_share_the_limit(serve):
    """Each hop would fit in the limit alone."""

    def script(conn):
        conn.recv(65536)
        time.sleep(LIMIT / 2)
        conn.sendall(
            b"HTTP/1.1 302 Found\r\nLocation: /next\r\nContent-Length: 0\r\n\r\n"
        )

    url = serve(script).replace("127.0.0.1", "localhost")
    start = time.monotonic()
    with (
        mock.patch.object(ssrf, "validate_hostname", return_value=["127.0.0.1"]),
        pytest.raises(requests.RequestException),
    ):
        ssrf.SSRFSafeSession().get(url, timeout=LIMIT)
    assert time.monotonic() - start < LIMIT * 2


def test_caldav_requests_share_the_limit(serve):
    """No request starts after the deadline of the service."""
    requests_seen = []

    def script(conn):
        requests_seen.append(conn.recv(65536))
        conn.sendall(HEAD % 2 + b"ok")

    url = serve(script)
    service = caldav.CalDAVService(url)
    assert service._request("GET", url).text == "ok"

    service.deadline = time.monotonic()
    with pytest.raises(caldav.CalDAVTransientError):
        service._request("PUT", url, data=b"x")
    assert len(requests_seen) == 1


def test_a_slow_caldav_server_is_stopped(serve):
    """The deadline also ends an answer that has started."""
    url = serve(_slow_body)
    service = caldav.CalDAVService(url)
    service.deadline = time.monotonic() + LIMIT
    start = time.monotonic()
    with pytest.raises(caldav.CalDAVTransientError):
        service._request("GET", url)
    assert time.monotonic() - start < TOO_LONG
