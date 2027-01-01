"""
Fuzzing tests for the time parsing takes.

A header or a body made of one short piece repeated is what makes a regular
expression, or a loop that starts over at each match, quadratic.

Run with: pytest -m fuzz tests/test_cost_fuzz.py
Or: make fuzz-jmap-email
"""

import os
import time

import pytest
from hypothesis import HealthCheck, Phase, given, settings
from hypothesis import strategies as st

from jmap_email import parse_email, preview_text

FUZZ_SETTINGS = {
    # Fewer than the other fuzz tests: each example parses ``_SIZE`` bytes.
    "max_examples": max(1, int(os.environ.get("FUZZ_EXAMPLES", "10000")) // 20),
    "deadline": None,
    "suppress_health_check": [HealthCheck.too_slow, HealthCheck.data_too_large],
    # Without shrinking: each try of a failure takes seconds or minutes.
    "phases": [Phase.explicit, Phase.reuse, Phase.generate],
}

# Under ``max_address_list_bytes``, past which addresses are not read.
_SIZE = 90_000
_MAX_SECONDS = 3

_HEADERS = [
    "Authentication-Results",
    "Content-Disposition",
    "Content-ID",
    "Content-Transfer-Encoding",
    "Content-Type",
    "Date",
    "From",
    "Message-ID",
    "Received",
    "References",
    "Subject",
    "To",
]
_HEADER_PIECES = [
    *" \ta0;=\"\\/'%*<>(),@:[]._-&é",
    "\r\n ",
    "\r\n\t",
    "=?",
    "?=",
    "=?utf-8?q?",
    "=?utf-8?b?",
    "a=b;",
    'a="b";',
    "a*0=b;",
    "a*=utf-8''b;",
    "<a@b.test>",
    "a@b.test,",
    'multipart/mixed; boundary="',
    "text/plain; name=",
    "attachment; filename=",
    "Thu, 31 Dec 2026 06:00:00 +0100",
]
_BODY_PIECES = [
    *" a<>&\"'=;/\\-\t",
    "\r\n",
    "\r\n\r\n",
    "--b",
    "--b--",
    "Content-Type: text/plain\r\n",
    "Content-Type: message/rfc822\r\n",
    "<p>",
    "</p>",
    "<!--",
    "-->",
    "<style>",
    "</style",
    "<a href='",
    "&#",
    "&amp",
    "](",
    "http://",
]


def _repeated(pieces):
    """One to three pieces repeated up to ``_SIZE``, after up to two."""
    return st.builds(
        lambda start, pump, end: (start + pump * (_SIZE // len(pump)) + end).encode(),
        st.lists(st.sampled_from(pieces), max_size=2).map("".join),
        st.lists(st.sampled_from(pieces), min_size=1, max_size=3).map("".join),
        st.sampled_from(["", "x", "\x01", *pieces]),
    )


def _assert_cheap(raw):
    start = time.process_time()
    parsed = parse_email(raw, extensions=True)
    for value in ((parsed or {}).get("bodyValues") or {}).values():
        preview_text(value["value"])
    assert time.process_time() - start < _MAX_SECONDS


@pytest.mark.fuzz
class TestCostFuzz:
    """Parsing stays linear on repeated pieces."""

    @given(name=st.sampled_from(_HEADERS), value=_repeated(_HEADER_PIECES))
    @settings(**FUZZ_SETTINGS)
    def test_header(self, name, value):
        """In a header of the message, then of a part."""
        header = name.encode() + b": " + value + b"\r\n"
        _assert_cheap(header + b"\r\nx\r\n")
        _assert_cheap(
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
            + header
            + b"\r\nx\r\n--b--\r\n"
        )

    @given(params=_repeated(_HEADER_PIECES))
    @settings(**FUZZ_SETTINGS)
    def test_multipart_content_type(self, params):
        """After a boundary: the checks of a multipart run once it reads."""
        _assert_cheap(
            b"Content-Type: multipart/mixed; boundary=b;" + params + b"\r\n\r\nx\r\n"
        )

    @given(
        content_type=st.sampled_from(
            [b"text/plain", b"text/html", b"multipart/mixed; boundary=b"]
        ),
        encoding=st.sampled_from([b"8bit", b"quoted-printable", b"base64"]),
        body=_repeated(_BODY_PIECES),
    )
    @settings(**FUZZ_SETTINGS)
    def test_body(self, content_type, encoding, body):
        """In a body, whatever its type and encoding."""
        _assert_cheap(
            b"From: a@b.test\r\nContent-Type: "
            + content_type
            + b"\r\nContent-Transfer-Encoding: "
            + encoding
            + b"\r\n\r\n"
            + body
        )
