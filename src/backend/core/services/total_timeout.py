"""HTTP requests with a limit on their total time.

The timeouts of requests apply to each read and each write: a server that sends
one byte at a time holds the caller for as long as it likes.
"""

import http.client
import io
import time

import requests
from requests.adapters import HTTPAdapter


class _DeadlineReader(io.RawIOBase):
    """Read the socket of a response until the deadline of its adapter."""

    def __init__(self, raw, sock, adapter):
        super().__init__()
        self._raw = raw
        self._sock = sock
        self._adapter = adapter

    def readable(self):
        return True

    def fileno(self):
        return self._raw.fileno()

    def readinto(self, buffer):
        self._sock.settimeout(self._adapter.time_left())
        return self._raw.readinto(buffer)

    def close(self):
        self._raw.close()
        super().close()


def _with_deadline(connection_cls, adapter):
    """Return ``connection_cls`` bound to the deadline of ``adapter``."""

    class DeadlineConnection(connection_cls):
        """Connection that stops at the deadline, sending or receiving."""

        def send(self, data):
            """Send the headers, or one part of the body."""
            if self.sock is None:
                self.connect()
            self.sock.settimeout(adapter.time_left())
            super().send(data)

        def response_class(self, sock, *args, **kwargs):
            """Build the response that ``getresponse`` reads."""
            response = http.client.HTTPResponse(sock, *args, **kwargs)
            response.fp = io.BufferedReader(
                _DeadlineReader(response.fp.detach(), sock, adapter)
            )
            return response

    return DeadlineConnection


class TotalTimeoutAdapter(HTTPAdapter):
    """HTTPAdapter that limits the time of a whole exchange, body included.

    The limit is the read timeout of the request, or ``deadline`` (a
    ``time.monotonic()`` value) when it is set. Not to be shared by threads.
    """

    deadline: float | None = None
    _ends_at: float | None = None

    def time_left(self) -> float | None:
        """Return the seconds left, or None without a limit."""
        if self._ends_at is None:
            return None
        left = self._ends_at - time.monotonic()
        if left <= 0:
            raise TimeoutError("The request took too long")
        return left

    def get_connection_with_tls_context(self, *args, **kwargs):
        """Return a pool whose connections stop at the deadline."""
        pool = super().get_connection_with_tls_context(*args, **kwargs)
        if pool.ConnectionCls.__name__ != "DeadlineConnection":
            pool.ConnectionCls = _with_deadline(pool.ConnectionCls, self)
        return pool

    def send(
        self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None
    ):
        connect, read = timeout if isinstance(timeout, tuple) else (timeout, timeout)
        self._ends_at = self.deadline
        if self._ends_at is None and read is not None:
            self._ends_at = time.monotonic() + read
        try:
            left = self.time_left()
        except TimeoutError as exc:
            raise requests.ConnectTimeout(exc, request=request) from exc
        if left is not None:
            timeout = (left if connect is None else min(connect, left), left)
        return super().send(
            request,
            stream=stream,
            timeout=timeout,
            verify=verify,
            cert=cert,
            proxies=proxies,
        )
