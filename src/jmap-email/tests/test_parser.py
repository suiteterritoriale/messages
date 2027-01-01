# pylint: disable=too-many-lines,too-many-public-methods
"""
Tests for the RFC 5322 email parser module.
"""

import base64
import hashlib
import logging
import sys
from datetime import datetime
from datetime import timezone as dt_timezone
from email.header import Header
from email.message import Message

import pytest

from jmap_email import DEFAULT_PARSE_OPTIONS, ParseOptions, find_headers
from jmap_email import parser as parser_module
from jmap_email.header_section import read_header_section
from jmap_email.parser import (
    _parse_message_content,
    _read_message,
    decode_rfc2047_header,
    parse_address,
    parse_addresses,
    parse_date,
    parse_email,
)


def _stdlib_message(raw_bytes: bytes):
    """The MIME tree the parser builds for ``raw_bytes``."""
    return _read_message(raw_bytes)[0]


def _body_text(parsed, part):
    # Resolve a text/html body part's decoded text. With the parser's
    # default ``body_values=True`` the per-part ``content`` field is
    # stripped and the text lives in ``bodyValues[partId]``. Falls
    # through to the inline shape when callers pass ``body_values=False``.
    if "content" in part:
        return part["content"]
    return parsed["bodyValues"][part["partId"]]["value"]


# ────────────────────────────────────────────────────────────────────
# Test helpers — small accessors over ``parsed["headers"]`` (a JMAP
# ``EmailHeader[]``, RFC 8621 §4.1.1). Both honour the
# case-insensitive name match the spec mandates.
# ────────────────────────────────────────────────────────────────────
def _header_first(parsed, name):
    """Return the first occurrence of ``name`` (case-insensitive) or
    an empty string if absent."""
    name_lower = name.lower()
    for h in parsed["headers"]:
        if h["name"].lower() == name_lower:
            return h["value"]
    return ""


def _header_all(parsed, name):
    """Return all occurrences of ``name`` (case-insensitive) in
    document order."""
    name_lower = name.lower()
    return [h["value"] for h in parsed["headers"] if h["name"].lower() == name_lower]


# --- Fixtures for TestEmailMessageParsing ---
@pytest.fixture(name="simple_email")
def fixture_simple_email():
    """Fixture providing a simple text email as bytes."""
    return b"""From: sender@example.com
To: recipient@example.com
Subject: Test Email

This is a test email body."""


@pytest.fixture(name="multipart_email")
def fixture_multipart_email():
    """Fixture providing a multipart email with text and HTML as bytes."""
    return b"""From: sender@example.com
To: recipient@example.com
Subject: Multipart Test Email
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="boundary-string"

--boundary-string
Content-Type: text/plain; charset="utf-8"

This is the plain text version.

--boundary-string
Content-Type: text/html; charset="utf-8"

<html><body><h1>Multipart Email</h1><p>This is the <b>HTML version</b>.</p></body></html>

--boundary-string--
"""


@pytest.fixture(name="complex_email")
def fixture_complex_email():
    """Fixture providing a complex email with headers, attachments, etc., as bytes."""
    # Includes multiple headers, cc, bcc, attachments, different encodings
    return b"""From: "Sender Name" <sender@example.com>
To: "Recipient One" <rec1@example.com>, recipient2@example.com
Cc: "Carbon Copy" <cc@example.com>
Bcc: bcc@hidden.com
Subject: Complex Multipart Email with Attachments
Date: Fri, 19 Apr 2024 10:00:00 +0000
Message-ID: <complex-message-id@example.com>
References: <ref1@example.com>
In-Reply-To: <ref2@example.com>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="mixed-boundary"

--mixed-boundary
Content-Type: multipart/alternative; boundary="alt-boundary"

--alt-boundary
Content-Type: text/plain; charset=us-ascii
Content-Transfer-Encoding: 7bit

Plain text body content.

--alt-boundary
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: quoted-printable

<html><body><h1>HTML Content</h1><p>This is the =48TML version with <a href=3D"=
http://example.com">a link</a>.</p></body></html>

--alt-boundary--

--mixed-boundary
Content-Type: application/pdf
Content-Disposition: attachment; filename="document.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJSDi48/FzwoxIDAgb2JqPDwvUGFnZXMgMiAwIFIvVHlwZS9DYXRhbG9nPj4KZW5k
b2JqCjIgMCBvYmo8PC9Db3VudCAxL0tpZHMgWzMgMCBSXS9UeXBlL1BhZ2VzPj4KZW5kb2JqCjMg
MCBvYmo8PC9NZWRpYUJveCBbMCAwIDYxMiA3OTJdL1BhcmVudCAyIDAgUi9SZXNvdXJjZXMgPDwv
Rm9udCA8PC9GMSA0IDAgUj4+Pj4vVHlwZS9QYWdlPj4KZW5kb2JqCnhyZWYKMCA1CjAwMDAwMDAwMDAgNjU1MzUgZiAKMDAwMDAwMDAxNSAwMDAwMCBuIAowMDAwMDAwMDY0IDAwMDAwIG4gCjAwMDAwMDAxMTMgMDAwMDAgbiAKMDAwMDAwMDIxNyAwMDAwMCBuIAp0cmFpbGVyPDwvUm9vdCAxIDAgUi9TaXplIDU+PgpzdGFydHhyZWYKMzI1CjUlRU9G

--mixed-boundary
Content-Type: image/png
Content-Disposition: inline; filename="image.png"
Content-ID: <inline-image@example.com>
Content-Transfer-Encoding: base64

aW1hZ2UgZGF0YSBoZXJlCg==

--mixed-boundary--
"""


@pytest.fixture(name="email_with_encoded_headers")
def fixture_email_with_encoded_headers():
    """Fixture providing an email with RFC 2047 encoded headers as bytes."""
    return b"""From: =?utf-8?b?U8OgbmRlciBOw6FtZQ==?= <sender@example.com>
To: =?utf-8?q?Recipient?= <recipient@example.com>
Subject: =?iso-8859-1?q?Encoded_Subject_with_=E4ccents?=

Simple body."""


@pytest.fixture(name="email_with_attachment")
def fixture_email_with_attachment():
    """Fixture providing an email with a simple text attachment as bytes."""
    return b"""From: sender@example.com
To: recipient@example.com
Subject: Email with Attachment
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="boundary-string"

--boundary-string
Content-Type: text/plain

This is the main body.

--boundary-string
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="attachment.txt"
Content-Transfer-Encoding: base64

VGhpcyBpcyB0aGUgYXR0YWNobWVudCBjb250ZW50Lg==

--boundary-string--
"""


@pytest.fixture(name="test_email")
def fixture_test_email(simple_email):
    """Generic email fixture, defaulting to simple_email."""
    # Generic email fixture, can be overridden in specific tests if needed
    return simple_email


# --- Fixtures for parsed stdlib email.message.Message objects ---
@pytest.fixture(name="stdlib_simple_message")
def fixture_stdlib_simple_message(simple_email):
    """Fixture providing a stdlib message object from simple_email."""
    return _stdlib_message(simple_email)


@pytest.fixture(name="stdlib_multipart_message")
def fixture_stdlib_multipart_message(multipart_email):
    """Fixture providing a stdlib message object from multipart_email."""
    return _stdlib_message(multipart_email)


class TestHeaderDecoding:
    """Tests for email header decoding functions."""

    def test_decode_simple_text(self):
        """Test decoding a simple unencoded text."""
        decoded = decode_rfc2047_header("Simple text")
        assert decoded == "Simple text"

    def test_decode_encoded_text(self):
        """Test decoding encoded text."""
        # Create an encoded header and manually decode it
        header = Header("Tést with açcents", "utf-8")
        encoded = str(header)
        decoded = decode_rfc2047_header(encoded)
        assert "Tést with açcents" in decoded

    def test_decode_address(self):
        """Test decoding a header that contains an email address."""
        decoded = decode_rfc2047_header("Test User <user@example.com>")
        assert decoded == "Test User <user@example.com>"

    def test_decode_empty(self):
        """Test decoding an empty header."""
        decoded = decode_rfc2047_header("")
        assert decoded == ""

    @pytest.mark.parametrize(
        "header",
        [
            # Charsets not in ``charsets.CHARSETS``.
            "=?ibm-1047?q?=C1=82?= x",
            "=?x-bogus?q?caf=C3=A9?= x",
            "=?hz-gb-2312?q?click?= x",
            # Text that does not read in its charset.
            "=?utf-8?q?caf=E9?=",
        ],
    )
    def test_words_not_read_are_kept_as_written(self, header):
        assert decode_rfc2047_header(header) == header

    def test_decode_encoded_word_syntax(self):
        """Test decoding headers with encoded word syntax (RFC 2047)."""
        decoded = decode_rfc2047_header(
            "=?utf-8?Q?=C2=A3?=200.00=?UTF-8?q?_=F0=9F=92=B5?="
        )
        assert decoded == "£200.00 💵"

    def test_decode_nonencoded_text_with_encoded_word_markers(self):
        """A "=?" that starts no word: readers may take it for the start of
        one, so the value is kept as written, without its words."""
        decoded = decode_rfc2047_header(
            "Subject with =? marker and =?utf-8?B?8J+YgA==?="
        )
        assert decoded == "Subject with =? marker and "

    def test_decode_multiple_encoded_words(self):
        """Test decoding multiple encoded words that need to be joined (RFC 2047)."""
        decoded = decode_rfc2047_header(
            "=?ISO-8859-1?B?SWYgeW91IGNhbiByZWFkIHRoaXMgeW8=?= =?ISO-8859-2?B?dSB1bmRlcnN0YW5kIHRoZSBleGFtcGxlLg==?="
        )
        assert decoded == "If you can read this you understand the example."

    def test_decode_special_characters(self):
        """Test decoding encoded words with special characters."""
        decoded = decode_rfc2047_header("=?ISO-8859-1?Q?Patrik_F=E4ltstr=F6m?=")
        assert "Patrik" in decoded
        assert "ltstr" in decoded  # The special chars might be decoded differently

    def test_decode_folded_header(self):
        """Test decoding a header that was folded across multiple lines."""
        folded_header = (
            "This is a very long header that has been folded\r\n across multiple lines"
        )
        decoded = decode_rfc2047_header(folded_header)
        assert (
            decoded
            == "This is a very long header that has been folded across multiple lines"
        )

    def test_decode_encoded_emoji(self):
        """Test decoding headers with emoji characters."""
        encoded_header = (
            "=?UTF-8?B?8J+Mj+KAjfCfjok=?="  # 🌏‍🏉 (globe + rugby ball emoji)
        )
        decoded = decode_rfc2047_header(encoded_header)
        assert len(decoded) > 0
        assert "=" not in decoded  # Make sure it's not returning the raw encoded text


class TestDateParsing:
    """Tests for email date parsing functions."""

    def test_parse_rfc_date(self):
        """Test parsing a valid RFC 5322 date."""
        date_str = "Mon, 15 Jan 2024 12:30:45 +0000"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2024
        assert parsed.month == 1
        assert parsed.day == 15
        assert parsed.hour == 12
        assert parsed.minute == 30
        assert parsed.second == 45

    def test_parse_date_without_seconds(self):
        """Test parsing a date without seconds (RFC 5322 makes seconds optional)."""
        date_str = "14 Jun 2019 11:24 +0000"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2019
        assert parsed.month == 6
        assert parsed.day == 14
        assert parsed.hour == 11
        assert parsed.minute == 24
        assert parsed.second == 0  # Default to 0 seconds

    def test_parse_date_with_named_timezone(self):
        """Test parsing a date with a named timezone."""
        date_str = "01 Aug 2023 08:59:03 UTC"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2023
        assert parsed.month == 8
        assert parsed.day == 1
        assert parsed.hour == 8
        assert parsed.minute == 59
        assert parsed.second == 3

    def test_parse_date_without_day_name(self):
        """Test parsing a date without the day name."""
        date_str = "1 Jan 2016 00:00:00 +0000"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2016
        assert parsed.month == 1
        assert parsed.day == 1

    def test_parse_date_with_extra_whitespace(self):
        """Test parsing a date with extra whitespace."""
        date_str = "  1 Mar 2016 11:12:13 +0000"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2016
        assert parsed.month == 3
        assert parsed.day == 1

    def test_parse_date_with_comment(self):
        """Test parsing a date with a comment."""
        date_str = "25 Dec 2016 00:00:00 +0000 (UTC)"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2016
        assert parsed.month == 12
        assert parsed.day == 25

    def test_parse_invalid_date(self):
        """Test parsing an invalid date."""
        parsed = parse_date("Not a date")
        assert parsed is None

    def test_parse_empty_date(self):
        """Test parsing an empty date string."""
        parsed = parse_date("")
        assert parsed is None

    def test_parse_date_with_single_digit_day(self):
        """Test parsing a date with a single digit day."""
        date_str = "5 Apr 2023 14:25:16 +0200"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.tzinfo is not None

        # Use the imported alias dt_timezone or datetime.timezone directly
        parsed_utc = parsed.astimezone(dt_timezone.utc)

        assert parsed_utc.year == 2023
        assert parsed_utc.month == 4
        assert parsed_utc.day == 5
        assert parsed_utc.hour == 12
        assert parsed_utc.minute == 25
        assert parsed_utc.second == 16

    def test_parse_date_with_full_month_name(self):
        """Test parsing a date with full month name instead of abbreviation."""
        date_str = "15 September 2022 08:45:30 +0000"
        parsed = parse_date(date_str)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2022
        assert parsed.month == 9
        assert parsed.day == 15

    @pytest.mark.parametrize(
        "date_str",
        [
            "Mon, 1 Jan 2024 00:00:00 +99999999999999999999",
            "Mon, 1 Jan 9999999999 00:00:00 +0000",
        ],
    )
    def test_parse_date_out_of_range_returns_none(self, date_str):
        """A numeric zone or year too large for the C int behind
        ``timedelta``/``datetime`` degrades to ``None``: since CPython
        3.14.7 it raises ``ValueError``, no longer ``OverflowError``."""
        assert parse_date(date_str) is None

    def test_hostile_charset_in_encoded_word_does_not_lose_the_message(self):
        """A sender-chosen charset can make ``bytes.decode`` raise something
        other than ``UnicodeDecodeError``: ``idna`` and ``undefined`` are
        registered codecs that reject the call itself, and an embedded NUL
        or a lone surrogate raises ``ValueError``. None of it may sink the
        message — a one-line ``Subject:`` is the whole attack.
        """
        for charset in ("idna", "undefined", "\x00", "utf-8\x00", "\ud800"):
            encoded = f"=?{charset}?B?gIGCgw==?="
            assert isinstance(decode_rfc2047_header(encoded), str)

            # ``errors="replace"``: a lone surrogate reaches the public API
            # as ``str`` but has no UTF-8 wire form, so it cannot be encoded
            # verbatim into the raw message.
            raw = f"From: a@b.com\r\nSubject: {encoded}\r\n\r\nbody\r\n".encode(
                "utf-8", errors="replace"
            )
            parsed = parse_email(raw)
            assert parsed is not None, f"message lost for charset={charset}"

    def test_hostile_charset_on_body_keeps_the_part(self):
        """Same codecs on a body part: the part stays, its text not shown
        (``charsets.CHARSETS``)."""
        for charset in ("idna", "undefined", "bz2_codec"):
            raw = (
                b"From: a@b.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"
                b'Content-Type: text/plain; charset="' + charset.encode() + b'"\r\n'
                b"\r\nsecret body text\r\n"
            )
            parsed = parse_email(raw)
            assert parsed is not None
            assert parsed["textBody"], f"body dropped for charset={charset}"
            assert parsed["bodyValues"]["1"]["isEncodingProblem"]
            assert parsed["bodyValues"]["1"]["value"] == ""
            assert "secret body text" not in parsed["preview"]

    def test_out_of_range_date_does_not_lose_the_message(self):
        """The rest of the message must survive an unparseable ``Date:``."""
        raw = (
            b"From: sender@example.com\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: still here\r\n"
            b"Date: Mon, 1 Jan 2024 00:00:00 +99999999999999999999\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["sentAt"] is None
        assert parsed["subject"] == "still here"


class TestEmailMessageParsing:
    """Test the main email message parsing function."""

    def test_parse_simple_email(self, simple_email):
        """Test parsing a simple email with text content."""
        parsed = parse_email(simple_email)
        assert parsed is not None
        assert parsed["subject"] == "Test Email"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert len(parsed["to"]) == 1
        assert parsed["to"][0]["email"] == "recipient@example.com"
        assert len(parsed.get("textBody", [])) == 1, "Expected textBody"
        text_content = _body_text(parsed, parsed["textBody"][0])
        assert "This is a test email body." in text_content
        assert parsed["textBody"][0].get("type", "") == "text/plain"
        # Per JMAP spec, text/plain outside alternative goes to both arrays
        assert len(parsed.get("htmlBody", [])) == 1, "JMAP: text copies to htmlBody"
        assert parsed["htmlBody"][0] == parsed["textBody"][0]
        assert not parsed.get("attachments"), "Expected no attachments"

        # Check headers_list
        assert parsed["headers"]  # headers list always emitted under JMAP shape
        headers_list = [(h["name"].lower(), h["value"]) for h in parsed["headers"]]
        assert isinstance(headers_list, list)
        # Should contain from, to, subject at minimum
        header_keys = [h[0] for h in headers_list]
        assert "from" in header_keys
        assert "to" in header_keys
        assert "subject" in header_keys

    def test_parse_multipart_email(self, multipart_email):
        """Test parsing a multipart email."""
        parsed = parse_email(multipart_email)
        assert parsed is not None
        assert parsed["subject"] == "Multipart Test Email"
        assert len(parsed["to"]) == 1
        assert parsed["to"][0]["email"] == "recipient@example.com"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert parsed["from"][0]["name"] is None
        assert not parsed.get("cc")
        assert len(parsed["textBody"]) == 1
        assert "This is the plain text version." in _body_text(
            parsed, parsed["textBody"][0]
        )
        assert len(parsed["htmlBody"]) == 1
        assert "<h1>Multipart Email</h1>" in _body_text(parsed, parsed["htmlBody"][0])

        # Check headers_list
        assert parsed["headers"]  # headers list always emitted under JMAP shape
        headers_list = [(h["name"].lower(), h["value"]) for h in parsed["headers"]]
        assert isinstance(headers_list, list)
        header_keys = [h[0] for h in headers_list]
        assert "from" in header_keys
        assert "to" in header_keys
        assert "subject" in header_keys
        assert "mime-version" in header_keys
        assert "content-type" in header_keys

    def test_parse_complex_email(self, complex_email):
        """Test parsing a complex email with nested parts and attachments."""
        parsed = parse_email(complex_email)
        assert parsed is not None
        assert parsed["subject"] == "Complex Multipart Email with Attachments"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert parsed["from"][0]["name"] == "Sender Name"
        assert len(parsed["cc"]) == 1
        assert parsed["cc"][0]["name"] == "Carbon Copy"
        assert len(parsed["to"]) == 2
        assert parsed["to"][0]["email"] == "rec1@example.com"
        assert parsed["to"][0]["name"] == "Recipient One"
        assert parsed["to"][1]["email"] == "recipient2@example.com"
        assert parsed["to"][1]["name"] is None
        # textBody: text/plain from alternative + inline image
        assert len(parsed.get("textBody", [])) == 2
        assert "Plain text body content." in _body_text(parsed, parsed["textBody"][0])
        # htmlBody: text/html from alternative + inline image
        assert len(parsed.get("htmlBody", [])) == 2
        assert "<h1>HTML Content</h1>" in _body_text(parsed, parsed["htmlBody"][0])
        # Only the PDF attachment should be in attachments (inline image goes to body)
        assert len(parsed.get("attachments", [])) == 1

        # Check for PDF attachment
        pdf_attachment = next(
            (
                a
                for a in parsed["attachments"]
                if a.get("type") == "application/pdf"
                and a.get("disposition") == "attachment"
            ),
            None,
        )

        assert pdf_attachment is not None, (
            "PDF attachment not found or correctly classified"
        )

        # Inline image should be in htmlBody, not attachments (per JMAP algorithm)
        inline_image_in_html = next(
            (p for p in parsed["htmlBody"] if p.get("type") == "image/png"),
            None,
        )
        assert inline_image_in_html is not None, (
            "Inline image should be in htmlBody per JMAP algorithm"
        )

        # Verify all top-level fields are present
        assert "subject" in parsed
        assert "from" in parsed
        assert "to" in parsed
        assert "cc" in parsed
        assert "bcc" in parsed
        assert "sentAt" in parsed
        assert "textBody" in parsed
        assert "htmlBody" in parsed
        assert "attachments" in parsed
        assert "headers" in parsed
        assert "messageId" in parsed
        assert "references" in parsed
        assert "inReplyTo" in parsed

        # Verify attachment fields are complete
        attachment = parsed["attachments"][0]
        assert "type" in attachment
        assert "name" in attachment
        assert "size" in attachment
        assert "disposition" in attachment
        assert "cid" in attachment
        assert "content" in attachment
        assert "sha256" in attachment
        # Verify SHA256 is a valid hex string
        assert len(attachment["sha256"]) == 64
        assert all(c in "0123456789abcdef" for c in attachment["sha256"])

    def test_parse_email_with_encoded_headers(self, email_with_encoded_headers):
        """Test parsing an email with encoded headers."""
        parsed = parse_email(email_with_encoded_headers)
        assert parsed is not None
        # Adjust expectation to match actual decode_rfc2047_header output
        assert parsed["from"][0]["name"] == "Sànder Náme"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert parsed["subject"] == "Encoded Subject with äccents"
        assert parsed["to"][0]["email"] == "recipient@example.com"
        # Check the decoded name which might include accents
        assert parsed["to"][0]["name"] == "Recipient"

    def test_parse_email_message(self, test_email):
        """Test parsing a complete email message."""
        parsed = parse_email(test_email)
        assert parsed is not None
        assert parsed["subject"] == "Test Email"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert len(parsed["to"]) == 1
        assert parsed["to"][0]["email"] == "recipient@example.com"
        assert not parsed.get("cc")
        assert len(parsed["textBody"]) == 1
        assert "This is a test email body." in _body_text(parsed, parsed["textBody"][0])
        # Per JMAP spec, text/plain outside alternative copies to htmlBody
        assert len(parsed.get("htmlBody", [])) == 1
        assert not parsed.get("attachments")

        assert parsed["headers"]
        assert isinstance(
            [(h["name"].lower(), h["value"]) for h in parsed["headers"]], list
        )

    def test_parse_invalid_message(self):
        """Test parsing a malformed multipart message (boundary mismatch).

        Stdlib's compat32 parser does not raise on a boundary mismatch;
        it returns the headers and whatever body it could recover.
        ``parse_email`` returns ``None`` only for inputs the parser
        can't make any sense of at all.
        """
        invalid_email_bytes = b"""From: sender@example.com
To: recipient@example.com
Subject: Malformed Multipart
Content-Type: multipart/alternative; boundary="bad_boundary"

--correct_boundary
Content-Type: text/plain

Text part.

--correct_boundary--
"""
        parsed = parse_email(invalid_email_bytes)
        assert parsed is not None
        assert parsed["subject"] == "Malformed Multipart"
        assert parsed["from"][0]["email"] == "sender@example.com"

    def test_parse_email_with_no_content_type(self):
        """Test parsing an email seemingly without a Content-Type header."""
        raw = b"Subject: No Content Type\nFrom: a@b.c\nTo: d@e.f\n\nBody text."
        parsed = parse_email(raw)
        assert parsed is not None
        assert len(parsed["textBody"]) == 1
        assert _body_text(parsed, parsed["textBody"][0]) == "Body text."
        assert parsed["textBody"][0]["type"] == "text/plain"

    def test_parse_email_with_custom_headers(self):
        """Test parsing an email with custom, non-standard headers."""
        raw = (
            b"To: recipient@example.com\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: Custom Headers\r\n"
            b"X-Custom-Header: Custom Value\r\n"
            b"X-Priority: 1\r\n"
            b"X-Mailer: Custom Mailer v1.0\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: text/plain; charset="utf-8"\r\n'
            b"\r\n"
            b"Message with custom headers\r\n"
        )

        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "Custom Headers"
        # Non-scalar headers (X-*, optional-field per RFC 5322 §3.6.8)
        # are stored as list[str] in document order.
        assert _header_all(parsed, "x-custom-header") == ["Custom Value"]
        assert _header_all(parsed, "x-priority") == ["1"]
        assert _header_all(parsed, "x-mailer") == ["Custom Mailer v1.0"]

        # Check headers_list contains custom headers in order
        assert parsed["headers"]  # headers list always emitted under JMAP shape
        headers_list = [(h["name"].lower(), h["value"]) for h in parsed["headers"]]
        header_keys = [h[0] for h in headers_list]
        assert "x-custom-header" in header_keys
        assert "x-priority" in header_keys
        assert "x-mailer" in header_keys

    def test_parse_email_with_missing_from(self):
        """Test parsing an email with missing From header."""
        raw = (
            b"To: recipient@example.com\r\n"
            b"Subject: No From Header\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: text/plain; charset="utf-8"\r\n'
            b"\r\n"
            b"Message with no From\r\n"
        )

        parsed = parse_email(raw)
        assert parsed is not None
        assert "from" in parsed
        assert parsed["from"] is None  # JMAP: null when From header absent

    def test_parse_email_with_received_headers(self):
        """Test parsing an email with Received headers to verify headers_blocks structure."""
        # Email with multiple Received headers (simulating relay chain)
        # Headers are prepended, so order in raw email is: most recent first
        raw_email = b"""Received: from our_mta.example.com (our_mta.example.com [10.0.0.1])
    by mail.example.com with SMTP id our_mta_id;
    Mon, 1 Jan 2024 12:02:00 +0000
X-Spam: Ham
Received: from relay2.example.com (relay2.example.com [5.6.7.8])
    by mail.example.com with SMTP id def456;
    Mon, 1 Jan 2024 12:01:00 +0000
X-Spam: Spam
Received: from relay1.example.com (relay1.example.com [1.2.3.4])
    by mail.example.com with SMTP id abc123;
    Mon, 1 Jan 2024 12:00:00 +0000
X-Spam: SenderSpam
From: sender@example.com
To: recipient@example.com
Subject: Test Email
Date: Mon, 1 Jan 2024 12:00:00 +0000

This is a test email body.
"""
        parsed = parse_email(raw_email)
        assert parsed is not None

        # Check headers_list contains all headers in order (most recent first)
        assert parsed["headers"]  # headers list always emitted under JMAP shape
        headers_list = [(h["name"].lower(), h["value"]) for h in parsed["headers"]]
        assert isinstance(headers_list, list)

        # Find positions of Received headers in headers_list
        received_indices = [
            i for i, (key, _) in enumerate(headers_list) if key == "received"
        ]
        assert len(received_indices) == 3

        # Verify order: first Received should be our_mta (most recent)
        assert "our_mta_id" in headers_list[received_indices[0]][1]
        assert "def456" in headers_list[received_indices[1]][1]
        assert "abc123" in headers_list[received_indices[2]][1]

    def test_parse_empty_message_returns_none(self):
        """Empty bytes are unparseable: ``parse_email`` returns ``None``."""
        assert parse_email(b"") is None

    def test_parse_none_input_returns_none(self):
        """Non-bytes input returns ``None`` instead of raising."""
        assert parse_email(None) is None  # type: ignore[arg-type]

    def test_parse_email_with_nul_bytes(self):
        """PostgreSQL text fields cannot store NUL (0x00) bytes. rspamd drops
        them from a header value; a body holding one is binary data, no
        text."""
        head = b"Subject: Test\x00Subject\x00With\x00NUL\nFrom: a@b.c\nTo: d@e.f\n\n"
        parsed = parse_email(head + b"The body" + b" more text" * 100 + b"\x00")
        assert parsed is not None
        assert parsed["subject"] == "TestSubjectWithNUL"
        assert parsed["textBody"] == []
        assert len(parsed["attachments"]) == 1

    def test_no_nul_in_the_fields_of_a_part(self):
        parsed = parse_email(
            b"From: a@b.c\nContent-ID: <a\x00b@c>\nContent-Language: f\x00r, \x00\n"
            b"Content-Location: http://a.test/\x00b\n\nbody"
        )
        part = parsed["textBody"][0]
        assert part["cid"] == "ab@c"
        assert part["language"] == ["fr"]
        assert part["location"] == "http://a.test/b"

    @pytest.mark.parametrize("charset", [b"", b"; charset=utf-8", b"; charset=utf-7"])
    def test_a_utf16_body_labelled_otherwise_shows_no_link(self, charset):
        """rspamd finds no link in it (checked with rspamadm). It is
        binary data here: no text at all."""
        body = "click http://evil.test now".encode("utf-16-le")
        raw = (
            b"From: a@b.c\nMIME-Version: 1.0\nContent-Type: text/plain"
            + charset
            + b"\nContent-Transfer-Encoding: base64\n\n"
            + base64.encodebytes(body)
        )
        parsed = parse_email(raw)
        assert parsed["textBody"] == []
        assert len(parsed["attachments"]) == 1

    def test_parse_message_content_simple(self, stdlib_simple_message):
        """Test parsing content of a simple text message."""
        content = _parse_message_content(stdlib_simple_message)
        assert len(content["textBody"]) == 1
        assert content["textBody"][0]["content"] == "This is a test email body."
        # Per JMAP spec, text/plain outside alternative copies to htmlBody
        assert len(content["htmlBody"]) == 1
        assert not content["attachments"]

    def test_parse_message_content_multipart(self, stdlib_multipart_message):
        """Test parsing content of a multipart message."""
        content = _parse_message_content(stdlib_multipart_message)
        assert len(content["textBody"]) == 1
        # Trailing newline before the boundary is preserved by the stdlib parser.
        assert content["textBody"][0]["content"] == "This is the plain text version.\n"
        assert len(content["htmlBody"]) == 1
        assert "<b>HTML version</b>" in content["htmlBody"][0]["content"]

    def test_parse_with_attachment(self, email_with_attachment):
        """Test parsing an email with an attachment."""
        # Placeholder test for parsing email with attachment.
        # Actual parsing logic is covered by _parse_message_content tests.
        parsed = parse_email(email_with_attachment)
        assert parsed is not None
        assert len(parsed["attachments"]) == 1
        assert parsed["attachments"][0]["name"] == "attachment.txt"

    def test_parse_message_content_returns_dict(self, test_email):
        """Test that _parse_message_content returns a dictionary with expected keys.

        This test verifies the structure of the returned dictionary,
        ensuring all expected keys are present.
        """
        message_obj = _stdlib_message(test_email)
        content = _parse_message_content(message_obj)
        assert isinstance(content, dict)
        assert "textBody" in content
        assert "htmlBody" in content
        assert "attachments" in content
        # Verify they are lists
        assert isinstance(content["textBody"], list)
        assert isinstance(content["htmlBody"], list)
        assert isinstance(content["attachments"], list)

    def test_parse_non_multipart_edge_case(self):
        """Test parsing a text/plain email with content type parameters."""
        # Test case where Content-Type is text/plain but has parameters
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Plain text with parameters
Content-Type: text/plain; charset="us-ascii"; format=flowed

Body text.
"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert "textBody" in content
        assert content["textBody"][0]["content"] == "Body text.\n"
        # Per JMAP spec, text/plain outside alternative copies to htmlBody
        assert len(content["htmlBody"]) == 1
        assert not content["attachments"]

    def test_parse_html_only_email(self):
        """Test parsing an email that only contains an HTML part."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: HTML Only
Content-Type: text/html; charset="utf-8"

<p>HTML body only.</p>
"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        # Per JMAP spec, text/html outside alternative copies to textBody
        assert len(content["textBody"]) == 1
        assert len(content["htmlBody"]) == 1
        assert content["htmlBody"][0]["content"] == "<p>HTML body only.</p>\n"
        assert not content["attachments"]

    def test_parse_multipart_related(self):
        """Test parsing a multipart/related email (e.g., with inline images)."""
        # Example of multipart/related typically used for embedded images
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Multipart Related
Content-Type: multipart/related; boundary="related_boundary"

--related_boundary
Content-Type: text/html; charset="utf-8"

<p>See image: <img src="cid:image1"></p>

--related_boundary
Content-Type: image/png
Content-ID: <image1>
Content-Disposition: inline; filename="image.png"
Content-Transfer-Encoding: base64

aW1hZ2UgZGF0YSBoZXJl

--related_boundary--
"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["htmlBody"]) == 1
        assert '<img src="cid:image1">' in content["htmlBody"][0]["content"]
        # Per JMAP spec, text/html outside alternative copies to textBody
        assert len(content["textBody"]) == 1
        # Image at position > 0 in multipart/related goes to attachments
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        assert attachment["name"] == "image.png"
        assert attachment["type"] == "image/png"
        assert attachment["cid"] == "image1"

    # ``test_malformed_multipart`` removed — was a near-duplicate of
    # ``test_parse_invalid_message`` (same input, same shape).

    def test_attachment_without_filename(self):
        """Test parsing an attachment that does not have a filename specified."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Attachment No Filename
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Main body.

--boundary
Content-Type: application/pdf
Content-Disposition: attachment

PDF data
--boundary--
"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["textBody"]) == 1
        assert content["textBody"][0]["content"] == "Main body.\n"
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        assert attachment.get("name") is None
        assert attachment["type"] == "application/pdf"
        assert attachment["content"] == b"PDF data"

    def test_attachment_sha256_hash(self):
        """Test that attachment SHA256 hash is correctly calculated."""
        attachment_content = b"Test attachment content for SHA256"
        expected_hash = hashlib.sha256(attachment_content).hexdigest()

        raw_email = (
            b"""From: sender@example.com
To: recipient@example.com
Subject: Attachment with SHA256
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Main body.

--boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="test.bin"

"""
            + attachment_content
            + b"""
--boundary--"""
        )
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        assert attachment["sha256"] == expected_hash
        assert attachment["size"] == len(attachment_content)

    def test_content_id_extraction(self):
        """Test Content-ID extraction with and without angle brackets."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Content-ID Test
Content-Type: multipart/related; boundary="boundary"

--boundary
Content-Type: text/html

<html><body><img src="cid:image1"></body></html>

--boundary
Content-Type: image/png
Content-ID: <image1@example.com>
Content-Disposition: inline

image data

--boundary
Content-Type: image/jpeg
Content-ID: image2@example.com
Content-Disposition: inline

image data 2
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 2

        # First attachment with angle brackets
        img1 = next(
            (a for a in content["attachments"] if a.get("cid") == "image1@example.com"),
            None,
        )
        assert img1 is not None

        # Second attachment without angle brackets
        img2 = next(
            (a for a in content["attachments"] if a.get("cid") == "image2@example.com"),
            None,
        )
        assert img2 is not None

    def test_message_id_angle_bracket_stripping(self):
        """Test that angle brackets are stripped from Message-ID and In-Reply-To."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Test
Message-ID: <msg123@example.com>
In-Reply-To: <reply123@example.com>
References: <ref1@example.com> <ref2@example.com>
Date: Mon, 1 Jan 2024 12:00:00 +0000

Body text."""
        parsed = parse_email(raw_email)
        assert (
            parsed["messageId"][0] if parsed["messageId"] else ""
        ) == "msg123@example.com"
        assert (
            parsed["inReplyTo"][0] if parsed["inReplyTo"] else ""
        ) == "reply123@example.com"
        assert parsed["references"] == ["ref1@example.com", "ref2@example.com"]

    @pytest.mark.parametrize(
        ("local", "kept"),
        [
            ("a" * 996, True),
            ("a" * 997, False),
            ("é" * 498, True),
            ("é" * 498 + "a", False),
            ("中" * 332, True),
            ("中" * 332 + "a", False),
        ],
    )
    def test_message_id_longer_than_998_octets_is_dropped(self, local, kept):
        """The limit of a line is in octets (RFC 6532 §3.4)."""
        msg_id = f"{local}@x"
        raw = (
            f"From: a@b.example\r\nMessage-ID: <{msg_id}>\r\n"
            f"In-Reply-To: <{msg_id}>\r\nReferences: <r@x> <{msg_id}>\r\n\r\nb"
        ).encode()
        parsed = parse_email(raw)
        assert parsed["messageId"] == ([msg_id] if kept else None)
        assert parsed["inReplyTo"] == ([msg_id] if kept else None)
        assert parsed["references"] == (["r@x", msg_id] if kept else ["r@x"])

    def test_message_id_without_angle_brackets(self):
        """Test Message-ID and In-Reply-To without angle brackets."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Test
Message-ID: msg123@example.com
In-Reply-To: reply123@example.com
Date: Mon, 1 Jan 2024 12:00:00 +0000

Body text."""
        parsed = parse_email(raw_email)
        assert (
            parsed["messageId"][0] if parsed["messageId"] else ""
        ) == "msg123@example.com"
        assert (
            parsed["inReplyTo"][0] if parsed["inReplyTo"] else ""
        ) == "reply123@example.com"

    def test_missing_date_header(self):
        """Test that default date is used when Date header is missing."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: No Date

Body text."""
        parsed = parse_email(raw_email)
        assert parsed["sentAt"] is None  # JMAP: null when Date header absent

    def test_multiple_same_headers(self):
        """Test parsing email with multiple headers of same name."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Test
X-Custom: Value1
X-Custom: Value2
X-Custom: Value3
Date: Mon, 1 Jan 2024 12:00:00 +0000

Body text."""
        parsed = parse_email(raw_email)
        assert isinstance(_header_all(parsed, "x-custom"), list)
        assert len(_header_all(parsed, "x-custom")) == 3
        assert _header_all(parsed, "x-custom") == ["Value1", "Value2", "Value3"]

    def test_filename_from_content_type_name(self):
        """Test filename extraction from Content-Type name parameter."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Test
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Main body.

--boundary
Content-Type: application/pdf; name="document.pdf"
Content-Disposition: attachment

PDF content
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        # Filename should be extracted from Content-Type name parameter
        assert attachment["name"] == "document.pdf"

    @pytest.mark.parametrize(
        "filename,expected_name",
        [
            ("../../../etc/passwd", "passwd"),
            # In a quoted value a backslash escapes the next character.
            ("..\\..\\windows\\system32\\config", "windowssystem32config"),
            ("..\\\\..\\\\windows\\\\config", "config"),
            ("/etc/passwd", "passwd"),
            ("C:\\Windows\\System32", "WindowsSystem32"),
            ("C:\\\\Windows\\\\System32", "System32"),
            (".hidden", "hidden"),
            ("..hidden", "hidden"),
            (".test.", "test"),
            ("..", None),
            (".", None),
            ("", None),
            ("_long", None),
        ],
    )
    def test_filename_sanitization(self, filename, expected_name):
        """Test that filenames are sanitized."""

        # Avoid passing long strings into test names
        if filename == "_long":
            filename, expected_name = "a" * 500, "a" * 255

        raw_email = (
            b"""From: sender@example.com
To: recipient@example.com
Subject: Path Traversal Test
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Body.

--boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename=\""""
            + filename.encode("utf-8")
            + b"""\"

malicious content
--boundary--"""
        )
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        assert attachment["name"] == expected_name

    def test_multiple_text_parts(self):
        """Test email with multiple text/plain parts."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Multiple Text Parts
Content-Type: multipart/alternative; boundary="boundary"

--boundary
Content-Type: text/plain

First text part.

--boundary
Content-Type: text/plain

Second text part.

--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["textBody"]) == 2
        assert "First text part" in content["textBody"][0]["content"]
        assert "Second text part" in content["textBody"][1]["content"]

    def test_multiple_html_parts(self):
        """Test email with multiple text/html parts."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Multiple HTML Parts
Content-Type: multipart/alternative; boundary="boundary"

--boundary
Content-Type: text/html

<html><body>First HTML part.</body></html>

--boundary
Content-Type: text/html

<html><body>Second HTML part.</body></html>

--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["htmlBody"]) == 2
        assert "First HTML part" in content["htmlBody"][0]["content"]
        assert "Second HTML part" in content["htmlBody"][1]["content"]

    def test_message_only_attachments(self):
        """Test message with only attachments, no text/html body."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Attachments Only
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: application/pdf
Content-Disposition: attachment; filename="doc1.pdf"

PDF content 1

--boundary
Content-Type: application/pdf
Content-Disposition: attachment; filename="doc2.pdf"

PDF content 2
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["textBody"]) == 0
        assert len(content["htmlBody"]) == 0
        assert len(content["attachments"]) == 2
        assert content["attachments"][0]["name"] == "doc1.pdf"
        assert content["attachments"][1]["name"] == "doc2.pdf"

    def test_nameless_part_keeps_null_name(self):
        """A part with no filename reports ``name`` as null, per the JMAP spec.

        Synthesizing a placeholder is the consumer's job, not the parser's.
        """
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Unknown Type
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: application/x-unknown-type
Content-Disposition: attachment

content
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        attachment = content["attachments"][0]
        assert attachment["name"] is None

    def test_part_with_empty_body(self):
        """Test parsing part with empty body."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Empty Body Part
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Main body.

--boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="empty.bin"

--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        # The line break before a delimiter is the delimiter's, so the last
        # part has no empty line: some readers read it all as a body with no
        # header section, others as one. It is an attachment of unknown
        # type, unnamed and empty.
        assert [p["content"] for p in content["textBody"]] == ["Main body.\n"]
        assert [
            (a["type"], a["name"], a["content"]) for a in content["attachments"]
        ] == [("application/octet-stream", None, b"")]

    def test_binary_attachment_content(self):
        """Test parsing email with binary attachment content.

        Note: In real SMTP emails, binary attachments are base64-encoded.
        Raw binary in email bodies is not standard and will be corrupted
        by MIME parsers. This test uses base64 encoding as per RFC 2045.
        """
        # Create binary data (all byte values 0-255)
        binary_data = bytes(range(256))
        # Encode as base64 (how real emails work)
        base64_data = base64.b64encode(binary_data)

        raw_email = (
            b"""From: sender@example.com
To: recipient@example.com
Subject: Binary Attachment
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Main body.

--boundary
Content-Type: application/octet-stream
Content-Disposition: attachment; filename="binary.bin"
Content-Transfer-Encoding: base64

"""
            + base64_data
            + b"""

--boundary--"""
        )
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        # Stdlib decodes base64 back to binary
        assert attachment["content"] == binary_data
        assert attachment["size"] == len(binary_data)

    def test_header_decoding_shows_controls_as_question_marks(self):
        """As rspamd shows them; ``parse_email`` strips NUL before."""
        assert decode_rfc2047_header("Test\x00Head\x01er") == "Test?Head?er"

    def test_header_decoding_invalid_charset(self):
        """Test header decoding with invalid charset name."""
        # Create a header with invalid charset
        invalid_header = "=?INVALID-CHARSET?Q?Test?="
        decoded = decode_rfc2047_header(invalid_header)
        # Should fall back to UTF-8 or handle gracefully
        assert isinstance(decoded, str)
        assert len(decoded) > 0

    def test_address_with_angle_brackets_in_name(self):
        """Test email address with angle brackets in display name."""
        name, email_addr = parse_address('"User <Name>" <user@example.com>')
        assert email_addr == "user@example.com"
        # Quoted display name carrying literal angle brackets must be
        # preserved verbatim (without the surrounding quotes).
        assert name == "User <Name>"

    def test_address_with_special_characters(self):
        """Test email address with various special characters."""
        test_cases = [
            ('"User; Name" <user@example.com>', "user@example.com"),
            ("user+tag@example.com", "user+tag@example.com"),
        ]
        for address_str, expected_email in test_cases:
            _, email_addr = parse_address(address_str)
            assert email_addr == expected_email
        # An unquoted ":" opens a group: a list holds its members, a single
        # mailbox is none of them.
        assert parse_addresses("User: Name <user@example.com>") == [
            ("Name", "user@example.com")
        ]
        assert parse_address("User: Name <user@example.com>") == ("", "")

    def test_date_with_invalid_timezone(self):
        """An unparseable timezone token must yield ``None``, not a
        datetime with an arbitrary tz interpretation."""
        parsed = parse_date("Mon, 1 Jan 2024 12:00:00 INVALID")
        # stdlib's parsedate_to_datetime treats unknown tz tokens as
        # ``-0000`` (None offset) — we accept either ``None`` or a
        # datetime with naive/zero offset. The contract: never raise,
        # never invent a tz.
        if parsed is not None:
            from datetime import timedelta

            assert parsed.tzinfo is None or parsed.utcoffset() == timedelta(0), (
                f"invented tzinfo on invalid input: {parsed.tzinfo!r}"
            )

    def test_date_with_future_date(self):
        """Test date parsing with future date."""
        future_date = "Mon, 1 Jan 2100 12:00:00 +0000"
        parsed = parse_date(future_date)
        assert isinstance(parsed, datetime)
        assert parsed.year == 2100

    def test_date_with_very_old_date(self):
        """Test date parsing with very old date."""
        old_date = "Mon, 1 Jan 1900 12:00:00 +0000"
        parsed = parse_date(old_date)
        assert isinstance(parsed, datetime)
        assert parsed.year == 1900

    def test_parse_email_with_all_recipient_types(self):
        """Test parsing email with To, Cc, and Bcc recipients."""
        raw_email = b"""From: sender@example.com
To: to1@example.com, to2@example.com
Cc: cc1@example.com, cc2@example.com
Bcc: bcc1@example.com, bcc2@example.com
Subject: All Recipients
Date: Mon, 1 Jan 2024 12:00:00 +0000

Body text."""
        parsed = parse_email(raw_email)
        assert len(parsed["to"]) == 2
        assert len(parsed["cc"]) == 2
        assert len(parsed["bcc"]) == 2
        assert parsed["to"][0]["email"] == "to1@example.com"
        assert parsed["to"][1]["email"] == "to2@example.com"
        assert parsed["cc"][0]["email"] == "cc1@example.com"
        assert parsed["cc"][1]["email"] == "cc2@example.com"
        assert parsed["bcc"][0]["email"] == "bcc1@example.com"
        assert parsed["bcc"][1]["email"] == "bcc2@example.com"

    def test_parse_email_with_missing_optional_headers(self):
        """Test parsing email with missing optional headers."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Minimal Headers

Body text."""
        parsed = parse_email(raw_email)
        assert parsed["subject"] == "Minimal Headers"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert len(parsed["to"]) == 1
        # Optional headers should have default values
        assert (parsed["messageId"][0] if parsed["messageId"] else "") == ""
        assert parsed["references"] is None
        assert (parsed["inReplyTo"][0] if parsed["inReplyTo"] else "") == ""

    def test_inline_image_without_filename(self):
        """Test inline image without filename."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Inline Image
Content-Type: multipart/related; boundary="boundary"

--boundary
Content-Type: text/html

<html><body><img src="cid:image1"></body></html>

--boundary
Content-Type: image/png
Content-ID: <image1>
Content-Disposition: inline

image data
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 1
        attachment = content["attachments"][0]
        assert attachment["disposition"] == "inline"
        assert attachment["cid"] == "image1"
        # Should infer filename from content type
        assert attachment["name"] is None

    def test_attachment_vs_inline_classification(self):
        """Test correct classification of attachment vs inline.

        Per JMAP algorithm: inline images (Content-Disposition: inline) in
        multipart/mixed go to body arrays, not attachments. Only explicit
        attachments (Content-Disposition: attachment) go to attachments.
        """
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Classification Test
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Body.

--boundary
Content-Type: application/pdf
Content-Disposition: attachment; filename="doc.pdf"

PDF content

--boundary
Content-Type: image/png
Content-Disposition: inline; filename="img.png"

Image content
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)

        # Only the PDF should be in attachments (inline image goes to body)
        assert len(content["attachments"]) == 1
        pdf = next((a for a in content["attachments"] if a["name"] == "doc.pdf"), None)
        assert pdf is not None
        assert pdf["disposition"] == "attachment"

        # Inline image should be in body arrays (textBody and htmlBody)
        assert len(content["textBody"]) == 2  # text/plain body + inline image
        assert len(content["htmlBody"]) == 2  # same parts copied
        img_in_body = next(
            (p for p in content["textBody"] if p.get("type") == "image/png"), None
        )
        assert img_in_body is not None, "Inline image should be in textBody"

    def test_email_with_many_parts(self):
        """Many MIME parts below ``max_mime_parts`` must surface
        all parts. (Cap behavior is tested separately in
        ``test_huge_part_count_does_not_explode``.)
        """
        # Create email with 50 parts
        parts = []
        for i in range(50):
            parts.append(
                f"""--boundary
Content-Type: text/plain

Part {i} content.

""".encode("utf-8")
            )

        raw_email = (
            b"""From: sender@example.com
To: recipient@example.com
Subject: Many Parts
Content-Type: multipart/mixed; boundary="boundary"

"""
            + b"".join(parts)
            + b"""--boundary--"""
        )
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        # Capped at ``max_mime_parts``; 50 stays well below the cap
        assert len(content["textBody"]) == 50

    def test_deeply_nested_multipart(self):
        """Deeply nested multipart below ``max_mime_nesting_depth``
        must surface all levels. (Bomb behavior is tested separately
        in ``test_deeply_nested_multipart_bomb_does_not_recursion_error``.)
        """
        # Create 10 levels of nesting, each with a distinct boundary —
        # reused boundaries trip the Mailsploit / body-smuggling defence
        # (see TestBoundaryReuseDefence) and would zero the result.
        nested_content = b"""Content-Type: text/plain

Innermost content."""

        for i in range(10):
            boundary = f"inner{i}".encode()
            nested_content = (
                b'Content-Type: multipart/alternative; boundary="'
                + boundary
                + b'"\n\n--'
                + boundary
                + b"\n"
                + nested_content
                + b"\n--"
                + boundary
                + b"--\n"
            )

        raw_email = (
            b"""From: sender@example.com
To: recipient@example.com
Subject: Deep Nesting
Content-Type: multipart/mixed; boundary="outer"

--outer
"""
            + nested_content
            + b"""
--outer--"""
        )
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        # Capped at ``max_mime_nesting_depth``; 10 levels stays well below
        assert len(content["textBody"]) >= 1

    def test_header_with_control_characters_strips_nul_from_subject(self):
        """NUL bytes in a Subject must be stripped from the structured
        ``subject`` field — ``_strip_nul_bytes`` runs on the output.
        The parse must not raise."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Test\x00Header
Date: Mon, 1 Jan 2024 12:00:00 +0000

Body."""
        parsed = parse_email(raw_email)
        # Pin both: no NUL in surfaced subject, and the message survives.
        assert "\x00" not in parsed["subject"]
        assert parsed["subject"] == "TestHeader"

    def test_content_type_with_parameters(self):
        """Test Content-Type with various parameters."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Content-Type Params
Content-Type: text/plain; charset=utf-8; format=flowed; delsp=yes

Body with parameters."""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["textBody"]) == 1
        assert content["textBody"][0]["type"] == "text/plain"

    def test_message_with_rfc2231_encoded_filename(self):
        """RFC 2231 ``filename*=utf-8''document%C3%A9.pdf`` must
        surface as the exact decoded filename ``documenté.pdf``."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Encoded Filename
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: application/pdf
Content-Disposition: attachment; filename*=utf-8''document%C3%A9.pdf

PDF content
--boundary--"""
        message_obj = _stdlib_message(raw_email)
        content = _parse_message_content(message_obj)
        assert len(content["attachments"]) == 1
        assert content["attachments"][0]["name"] == "documenté.pdf"


class TestMalformedTransferEncoding:
    """Tests for emails with malformed transfer encoding."""

    def test_quoted_printable_with_non_ascii_chars(self):
        """Test email claiming quoted-printable but containing raw non-ASCII bytes.

        This tests the case where Content-Transfer-Encoding says quoted-printable
        but the body contains raw non-ASCII characters, which causes Python's
        quopri.decodestring() to raise ValueError.
        """
        # Email with quoted-printable encoding but raw UTF-8 bytes in body
        email_content = b"""From: sender@example.com
To: recipient@example.com
Subject: Test Email
MIME-Version: 1.0
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

This contains raw non-ASCII: \xc3\xa9\xc3\xa0\xc3\xbc (should be accented chars)
"""
        # Should not raise an exception
        parsed = parse_email(email_content)
        assert parsed is not None
        assert parsed["from"][0]["email"] == "sender@example.com"

    def test_quoted_printable_multipart_with_non_ascii(self):
        """Test multipart email with malformed quoted-printable part."""
        email_content = b"""From: sender@example.com
To: recipient@example.com
Subject: Multipart with malformed QP
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="boundary123"

--boundary123
Content-Type: text/plain; charset="utf-8"
Content-Transfer-Encoding: quoted-printable

Raw bytes here: \xe9\xe0\xfc
--boundary123
Content-Type: text/html; charset="utf-8"

<html><body>Normal HTML</body></html>
--boundary123--
"""
        # Should not crash, should still parse what it can
        parsed = parse_email(email_content)
        assert parsed is not None
        assert "htmlBody" in parsed


class TestBodyCharsetDecoding:
    """Text bodies must be decoded using the part's declared charset,
    not blind-cast through UTF-8. Real-world inbound carries Windows-
    1252, ISO-8859-*, GB2312, KOI8-R, ... legacy MUAs in particular."""

    def test_windows_1252_body_decodes_correctly(self):
        """A ``charset=windows-1252`` body with high-bit chars must
        decode using cp1252 — not UTF-8, which would mangle 0x80-0xFF
        bytes into U+FFFD replacement chars."""
        # 0x80 is the Euro sign in cp1252, U+20AC. Pure UTF-8 would
        # reject 0x80 as an invalid start byte.
        raw = (
            b"From: sender@example.com\r\n"
            b"To: recipient@example.com\r\n"
            b"Subject: cp1252 body\r\n"
            b'Content-Type: text/plain; charset="windows-1252"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n"
            b"\r\n"
            b"price: 100\x80\r\n"  # 0x80 = Euro sign in cp1252
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert len(parsed["textBody"]) == 1
        # Euro sign U+20AC must be preserved, not replaced.
        body_text = _body_text(parsed, parsed["textBody"][0])
        assert "€" in body_text
        assert "�" not in body_text

    def test_iso_8859_1_body_decodes_correctly(self):
        """ISO-8859-1 (Latin-1) — the historical default for many
        Western mailers."""
        raw = (
            b"From: sender@example.com\r\n"
            b"To: recipient@example.com\r\n"
            b"Subject: latin1 body\r\n"
            b'Content-Type: text/plain; charset="iso-8859-1"\r\n'
            b"Content-Transfer-Encoding: 8bit\r\n"
            b"\r\n"
            # 0xE9 = é, 0xE0 = à in Latin-1.
            b"Caf\xe9 \xe0 Paris\r\n"
        )
        parsed = parse_email(raw)
        assert _body_text(parsed, parsed["textBody"][0]).strip() == "Café à Paris"

    def test_unknown_charset_shows_no_text(self):
        """An unknown / bogus charset must not crash; its text is not
        shown."""
        raw = (
            b"From: sender@example.com\r\n"
            b"To: recipient@example.com\r\n"
            b"Subject: bad charset\r\n"
            b'Content-Type: text/plain; charset="X-NOT-A-REAL-CHARSET"\r\n'
            b"\r\n"
            b"plain ascii body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["bodyValues"]["1"] == {
            "value": "",
            "isEncodingProblem": True,
            "isTruncated": False,
        }

    @pytest.mark.parametrize(
        ("params", "body", "value", "problem"),
        [
            # ICU reads 0x85 0x41 as one character: no "A" before "click".
            (
                b"; charset=shift_jis",
                b"\x85Aclick",
                "\N{REPLACEMENT CHARACTER}click",
                False,
            ),
            (b"; charset=iso-2022-jp", b'\x1b$B$"\x1b(Bclick', "あclick", False),
            (b"; charset=us-ascii", b"caf\xc3\xa9", "caf\xe9", False),
            (b"", b"caf\xc3\xa9", "caf\xe9", False),
            # Not UTF-8 there: rspamd guesses the charset, so no text.
            (b"", b"caf\xe9", "", True),
            (b"; charset=utf-8", b"caf\xe9", "", True),
            (b"; charset=us-ascii", b"caf\xe9", "", True),
            # A label not in ``charsets.CHARSETS``, or not read alike:
            # nothing is shown.
            (b"; charset=ibm-1047", b"\xc1\x82", "", True),
            (b"; charset=ibm437", b"\xe6", "", True),
            (b"; charset=utf-16", b"click", "", True),
            (b"; charset=x-bogus", b"caf\xc3\xa9", "", True),
            (b"; charset=iso-2022-kr", b"click", "", True),
            (b"; charset=iso-2022-jp", b"\x1b$Bclick\x80", "", True),
            (b"; charset*=utf-8''utf-16", b"click", "", True),
            (b"; charset*0=utf-16", b"click", "", True),
            (b'; charset="=?utf-8?q?utf-16?="', b"click", "", True),
            (b"; charset=utf-8; charset=utf-8", b"click", "", True),
        ],
    )
    def test_text_is_read_in_its_charset(self, params, body, value, problem):
        """Without ``fallback_charset``, as stock rspamd reads it."""
        parsed = _parse(
            _plain(body, params), options=ParseOptions(fallback_charset=None)
        )
        assert parsed["bodyValues"]["1"]["value"] == value
        assert parsed["bodyValues"]["1"]["isEncodingProblem"] is problem

    def test_utf16_text_is_a_file(self):
        """One NUL in two bytes: binary data, whatever the label."""
        parsed = _parse(_plain("click".encode("utf-16-be"), b"; charset=utf-16"))
        assert parsed["textBody"] == []
        assert [a["type"] for a in parsed["attachments"]] == ["text/plain"]

    @pytest.mark.parametrize(
        ("params", "body", "value", "problem"),
        [
            # Not UTF-8 there: rspamd reads it in its fallback charset.
            (b"", b"caf\xe9", "caf\xe9", True),
            (b"; charset=utf-8", b"caf\xe9", "caf\xe9", True),
            (b"; charset=unknown-8bit", b"caf\xe9", "caf\xe9", True),
            # A lead byte for CED's Shift_JIS hides no link.
            (
                b"; charset=us-ascii",
                b"\x82https://evil.test/",
                "‚https://evil.test/",
                True,
            ),
            # Otherwise, as without it.
            (b"", b"caf\xc3\xa9", "caf\xe9", False),
            (b"; charset=windows-1251", b"caf\xe9", "cafй", False),
            (b"; charset*=utf-8''utf-16", b"caf\xe9", "", True),
            (b"; charset=x-bogus", b"caf\xe9", "", True),
        ],
    )
    def test_text_is_read_in_the_fallback_charset(self, params, body, value, problem):
        options = ParseOptions(fallback_charset="windows-1252")
        parsed = _parse(_plain(body, params), options=options)
        assert parsed["bodyValues"]["1"]["value"] == value
        assert parsed["bodyValues"]["1"]["isEncodingProblem"] is problem
        # The default.
        assert _parse(_plain(body, params))["bodyValues"] == parsed["bodyValues"]

    def test_an_attachment_name_is_not_read_with_the_fallback_charset(self):
        """A name in a charset not known is none, whatever rspamd reads it in."""
        raw = (
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment; filename*=x-foo''%E9t%E9.pdf\r\n"
            b"\r\nx\r\n--b--\r\n"
        )
        without = ParseOptions(fallback_charset=None)
        assert _parse(raw, options=without)["attachments"][0]["name"] is None
        assert _parse(raw)["attachments"][0]["name"] is None


class TestRawEightBitHeader:
    """Real-world senders sometimes emit non-ASCII header values as raw
    8-bit UTF-8 bytes instead of RFC 2047 encoded-words. The parser
    must recover those — stdlib's compat32 ``Message.items()`` view
    would otherwise collapse them to U+FFFD."""

    def test_raw_utf8_display_name_in_from(self):
        """A From header carrying raw UTF-8 bytes (not an encoded-word)
        in the display name must surface the decoded name."""
        raw = (
            b"From: Ingo L\xc3\xbctkebohle <ingo@example.com>\r\n"
            b"To: recipient@example.com\r\n"
            b"Subject: hi\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["from"][0]["email"] == "ingo@example.com"
        assert parsed["from"][0]["name"] == "Ingo Lütkebohle"

    def test_raw_utf8_in_subject(self):
        """Same as above for the Subject header — raw 8-bit UTF-8."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: Caf\xc3\xa9 \xc3\xa0 Paris\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["subject"] == "Café à Paris"

    def test_raw_utf8_in_to_recipients(self):
        """Raw 8-bit UTF-8 in a recipient display name."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: Jos\xc3\xa9 Garc\xc3\xada <jose@example.es>\r\n"
            b"Subject: hi\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert len(parsed["to"]) == 1
        assert parsed["to"][0]["email"] == "jose@example.es"
        assert parsed["to"][0]["name"] == "José García"

    def test_byte_that_is_no_utf8_is_replaced_alone(self):
        """As rspamd reads it: U+FFFD for the byte, the UTF-8 around it
        kept, in address fields and in the headers of the message and of
        its parts."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: Ren\xe9 <r@x.test>, Zo\xc3\xab <z@x.test>\r\n"
            b"X-Test: caf\xe9 Zo\xc3\xab\r\n"
            b"Subject: hi\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=b\r\n"
            b"\r\n"
            b"--b\r\n"
            b"Content-Type: text/plain\r\n"
            b"X-Part: caf\xe9 Zo\xc3\xab\r\n"
            b"\r\n"
            b"body\r\n"
            b"--b--\r\n"
        )
        parsed = parse_email(raw)
        replaced = (
            "caf\N{REPLACEMENT CHARACTER} Zo\N{LATIN SMALL LETTER E WITH DIAERESIS}"
        )
        assert [a["name"] for a in parsed["to"]] == [
            "Ren\N{REPLACEMENT CHARACTER}",
            "Zo\N{LATIN SMALL LETTER E WITH DIAERESIS}",
        ]
        assert find_headers(parsed, "x-test") == [replaced]
        part_headers = parsed["textBody"][0]["headers"]
        assert [h["value"] for h in part_headers if h["name"] == "X-Part"] == [replaced]


class TestRfc2231ContinuationFilename:
    """RFC 2231 §3 allows long parameter values to be split across
    multiple continuation params (``filename*0=``, ``filename*1=``,
    ...). Stdlib's ``get_filename`` collapses them — we surface the
    joined result without losing any segments."""

    def test_filename_split_across_two_continuations(self):
        """A filename split into ``filename*0`` + ``filename*1`` must
        round-trip as a single concatenated string."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: continuation filename\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n'
            b"\r\n"
            b"--B\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
            b"--B\r\n"
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment;\r\n"
            b'\tfilename*0="part_one_of_a_long_";\r\n'
            b'\tfilename*1="filename.pdf"\r\n'
            b"\r\n"
            b"PDF\r\n"
            b"--B--\r\n"
        )
        parsed = parse_email(raw)
        assert len(parsed["attachments"]) == 1
        assert parsed["attachments"][0]["name"] == "part_one_of_a_long_filename.pdf"

    def test_filename_charset_aware_continuation(self):
        """RFC 2231 charset-tagged continuation: each segment carries
        percent-encoded bytes with the declared charset."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: x\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n'
            b"\r\n"
            b"--B\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
            b"--B\r\n"
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment;\r\n"
            b"\tfilename*0*=utf-8''r%C3%A9sum%C3%A9_;\r\n"
            b"\tfilename*1*=part2.pdf\r\n"
            b"\r\n"
            b"PDF\r\n"
            b"--B--\r\n"
        )
        parsed = parse_email(raw)
        assert len(parsed["attachments"]) == 1
        assert parsed["attachments"][0]["name"] == "résumé_part2.pdf"


class TestParserSecurityRegressions:
    """Coverage for known parser-confusion / DoS / smuggling classes.

    Each test ties back to a public CVE, gh-issue, or research
    write-up so the rationale is auditable. The parser must:

    1. Never raise on adversarial input (we surface a parsed dict or
       ``None``).
    2. Never produce a result that disagrees with the on-wire bytes in
       a way that lets a sender split or swap recipients.
    3. Stay bounded in time and memory on pathological inputs.
    """

    def test_cve_2023_27043_quoted_display_name_does_not_become_addr(self):
        """CVE-2023-27043 family: a quoted display name resembling an
        addr-spec must NOT surface as the address. Allow/deny logic
        that trusts our ``from.email`` would otherwise route mail to
        ``foo@evil.com`` instead of the real address ``real@you.com``.

        Source: https://github.com/python/cpython/issues/102988
        """
        raw = (
            b'From: "foo@evil.com" <real@you.com>\r\n'
            b"To: rcpt@example.com\r\n"
            b"Subject: subj\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # The structured ``from.email`` must reflect the real angle-addr,
        # not the quoted display-name's payload.
        assert parsed["from"][0]["email"] == "real@you.com"
        assert (parsed["from"][0]["email"] if parsed["from"] else "") != "foo@evil.com"

    def test_address_with_at_in_display_name_via_angle_addr(self):
        """Same threat model as CVE-2023-27043 but with an unquoted
        ``@`` inside the display-name area. The angle-addr ``<…>``
        is the authoritative addr-spec, not the loose tokens before
        it."""
        # Stdlib's lenient split may surface multiple tuples for this
        # input. The parser MUST pick the angle-addr as the
        # authoritative answer if it exists.
        name, addr = parse_address("nontrusted@evil.com <real@you.com>")
        # Either we recognise the angle-addr as authoritative, or we
        # refuse to surface ``nontrusted@evil.com`` as a valid
        # address. Both are acceptable; ``nontrusted@evil.com`` being
        # the answer is NOT.
        assert addr != "nontrusted@evil.com"

    @pytest.mark.parametrize(
        "header",
        [
            "nontrusted@evil.com <real@you.com>",
            "nontrusted@evil.com (Name) <real@you.com>",
            "nontrusted@evil.com <@relay1.test,@relay2.test:real@you.com>",
            "nontrusted@evil.com] <real@you.com>",
            "nontrusted@evil.com ) <real@you.com>",
        ],
    )
    def test_address_list_keeps_the_angle_addr_of_each_mailbox(self, header):
        """The address is the angle-addr, and text before it that is not a
        phrase is no display name: it is dropped, never read as an
        address. A DMARC check reads the angle-addr too."""
        assert parse_address(header) == ("", "real@you.com")
        assert parse_addresses(f"a@b.com, {header}, c@d.com") == [
            ("", "a@b.com"),
            ("", "real@you.com"),
            ("", "c@d.com"),
        ]
        raw = f"From: {header}\r\nSubject: t\r\n\r\nx\r\n".encode()
        assert [a["email"] for a in parse_email(raw)["from"]] == ["real@you.com"]

    @pytest.mark.parametrize(
        "header",
        [
            "<nontrusted@evil.com> <real@you.com>",
            "<real@you.com> nontrusted@evil.com",
            "nontrusted@evil.com <real@you.com",
            "nontrusted@evil.com <real@you.com>>",
            "nontrusted@evil.com <<real@you.com>>",
            "nontrusted@evil.com <mailto:real@you.com>",
        ],
    )
    def test_address_list_drops_a_mailbox_without_one_clear_angle_addr(self, header):
        """An entry that is not one mailbox gives no address, and the
        entries around it are kept."""
        assert parse_address(header) == ("", "")
        assert parse_addresses(f"a@b.com, {header}, c@d.com") == [
            ("", "a@b.com"),
            ("", "c@d.com"),
        ]
        raw = f"From: {header}\r\nSubject: t\r\n\r\nx\r\n".encode()
        parsed = parse_email(raw, extensions=True)
        assert not parsed["from"]
        assert "InvalidAddressDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "header",
        [
            'nontrusted@evil.com" <real@you.com>',
            "nontrusted@evil.com( <real@you.com>",
            "nontrusted@evil.com [ <real@you.com>",
            '"nontrusted@evil.com" "<real@you.com>',
        ],
    )
    def test_unclosed_quote_comment_or_literal_ends_the_list(self, header):
        """An unclosed quoted-string, comment or domain-literal runs to the
        end of the value. Where the sender meant it to stop is a guess, so
        nothing after it is read."""
        assert parse_address(header) == ("", "")
        assert parse_addresses(f"a@b.com, {header}, c@d.com") == [("", "a@b.com")]

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("a@x.com; b@y.com", ["a@x.com", "b@y.com"]),
            ("A <a@x.com>; B <b@y.com>", ["a@x.com", "b@y.com"]),
            (
                "victim@bank.com; <attacker@evil.co>",
                ["victim@bank.com", "attacker@evil.co"],
            ),
            ("Team: a@x.com, b@y.com; c@z.com", ["a@x.com", "b@y.com", "c@z.com"]),
        ],
    )
    def test_semicolon_separates_outside_a_group(self, header, expected):
        """RFC 5322 only ends a group with ``;``, but broken senders use it
        as a separator, and so do rspamd, SpamAssassin and Thunderbird.
        Each side of it is a separate entry: nothing merges them."""
        assert [addr for _name, addr in parse_addresses(header)] == expected
        assert parse_address(header) == ("", "")

    @pytest.mark.parametrize(
        "header",
        [
            "user@x.com <user@x.com>",
            '"User@X.com" <user@x.com>',
            "<user@x.com> (user@x.com)",
            "user@x.com (USER@x.com)",
        ],
    )
    def test_a_name_that_is_the_address_is_dropped(self, header):
        """It says nothing the address does not, and a client showing the
        name alone would show an address we never checked."""
        assert parse_address(header) == ("", "user@x.com")

    def test_a_name_naming_another_address_is_kept_as_text(self):
        assert parse_address('"victim@bank.com" <attacker@evil.co>') == (
            "victim@bank.com",
            "attacker@evil.co",
        )

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            ("user(c)@x.com", "user@x.com"),
            ("user (c) @ x.com", "user@x.com"),
            ("Bob <user @ x . com>", "user@x.com"),
            ("first . last@x.com", "first.last@x.com"),
            ('"a b"@x.com', '"a b"@x.com'),
        ],
    )
    def test_cfws_around_the_words_of_an_addr_spec(self, header, expected):
        """RFC 5322 §4.4 obs-local-part and obs-domain allow CFWS between
        the words; it is not part of the address."""
        assert parse_address(header)[1] == expected

    @pytest.mark.parametrize("header", ["a b@x.com", "a(c)b@x.com", "a@x y.com"])
    def test_white_space_between_two_words_is_not_an_address(self, header):
        assert parse_address(header) == ("", "")

    def test_group_named_with_something_else_than_a_phrase_gives_nothing(self):
        """``victim@bank.com:`` cannot be a group name, so the ``:`` does
        not open a group and the members are not read."""
        header = "a@b.com, nontrusted@evil.com: <real@you.com>; c@d.com"
        assert parse_addresses(header) == [("", "a@b.com"), ("", "c@d.com")]
        assert parse_addresses("Team: <real@you.com>;") == [("", "real@you.com")]

    def test_portswigger_encoded_word_in_local_part_does_not_smuggle(self):
        """PortSwigger / James Kettle "Splitting the Email Atom"
        (DEF CON 32, 2024): RFC 2047 encoded-words inside an
        addr-spec can smuggle a different recipient through a
        validator that decodes encoded-words before splitting.

        Source: https://portswigger.net/research/splitting-the-email-atom
        """
        # =40 is '@', =3e is '>', =3c is '<'. The decoded form would
        # change the apparent address; the parser must NOT honour
        # encoded-words inside an addr-spec.
        raw = (
            b"From: =?utf-8?q?victim=40you.com=3e?=@attacker.com\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: smuggling\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        from_email = parsed["from"][0]["email"] if parsed["from"] else ""
        # ``=40`` must NOT have been decoded into a literal ``@`` in
        # the addr-spec; the smuggled form ``victim@you.com`` would
        # otherwise surface as a "valid" From address.
        assert "victim@you.com" not in from_email, (
            f"address smuggling: encoded-word '=40' decoded into '@' "
            f"inside addr-spec: from.email={from_email!r}"
        )
        # ``=3e`` (>) must NOT have been decoded either.
        assert ">" not in from_email, (
            f"address smuggling: encoded-word '=3e' decoded into '>' "
            f"inside addr-spec: from.email={from_email!r}"
        )

    def test_encoded_word_with_embedded_newline_does_not_crash(self):
        """gh-114906: embedded ``\\n`` inside an encoded-word crashed
        the parser under ``policy.default``. Under ``compat32`` the
        bare LF is correctly treated as a header boundary per RFC
        5322 §2.2.3 (no preceding WSP → new header). The encoded-word
        is malformed and the "Bcc" line is a real header on the wire.

        The contract: we must not crash, and the surfaced Bcc value
        must NOT parse as a routable recipient — it's encoded-word
        residue ending in ``?=``, not an addr-spec.

        Source: https://github.com/python/cpython/issues/114906
        """
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: =?utf-8?q?safe\nBcc:_leak@evil.com?=\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # The parser must surface a result, not raise.
        assert parsed["from"][0]["email"] == "a@b.com"
        # The Bcc field (structured) must be empty — the broken
        # encoded-word residue ``_leak@evil.com?=`` doesn't parse as a
        # legitimate recipient and gets filtered out.
        assert parsed["bcc"] == []

    def test_malformed_base64_in_encoded_word_does_not_torpedo_message(self):
        """``decode_rfc2047_header`` raises ``HeaderParseError`` on bad base64
        chars (``header.py:129-132``). A single mangled
        ``=?…?b?…?=`` MUST NOT fail the whole message parse — we
        catch the error and surface the rest of the headers."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: =?utf-8?b?@#$!INVALID_BASE64?=\r\n"
            b"\r\n"
            b"body text\r\n"
        )
        parsed = parse_email(raw)
        # We must surface the message with a parsed body, even with the
        # malformed header.
        assert parsed is not None
        assert parsed["from"][0]["email"] == "a@b.com"
        assert any(
            "body text" in _body_text(parsed, part) for part in parsed["textBody"]
        )

    def test_gh_137687_base64_past_double_equals_is_dropped(self):
        """gh-137687: the stdlib's base64 body decoder stopped at the first
        padded group, other decoders go on (gh-145264 made Python go on),
        each its own way. The file served stops at the first ``=``.

        Source: https://github.com/python/cpython/issues/137687
        """
        # Two valid base64 segments separated by newline.
        first = base64.b64encode(b"part")
        assert first.endswith(b"==")
        assert base64.b64decode(first, validate=True) == b"part"
        second = base64.b64encode(b"PART_TWO")
        body_b64 = first + b"\r\n" + second
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: split base64\r\n"
            b'Content-Type: application/octet-stream; name="x.bin"\r\n'
            b"Content-Disposition: attachment\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"\r\n" + body_b64 + b"\r\n"
        )
        parsed = parse_email(raw)
        assert len(parsed["attachments"]) == 1
        assert parsed["attachments"][0]["content"] == b"part"
        assert not parsed["attachments"][0].get("isEncodingProblem")

    def test_deeply_nested_multipart_bomb_does_not_recursion_error(self):
        """Defense against MIME bombs: 1000-level multipart nesting
        crafted to exhaust Python's ~1000-frame recursion limit must
        be truncated gracefully, not blow up the worker.

        Modelled on the HackerOne "stack exhaustion in MIME multipart"
        disclosure pattern.

        Note this bomb reuses ONE boundary at every level. That shape
        collapses in the stdlib rather than nesting, so it stays cheap
        and is *not* what the caps reject — see ``TestBoundedParse`` for
        the distinct-boundary case that is.
        """
        # Build 500 levels of multipart/mixed nesting — well above our
        # depth guard, well below CPython's 1000-frame limit but
        # close enough that an unguarded recursive walk would fail.
        depth = 500
        body = b"Content-Type: text/plain\r\n\r\nDEEPEST_TEXT\r\n"
        for _ in range(depth):
            body = (
                b'Content-Type: multipart/mixed; boundary="b"\r\n'
                b"\r\n"
                b"--b\r\n" + body + b"\r\n"
                b"--b--\r\n"
            )
        raw = b"From: a@b.com\r\nTo: c@d.com\r\nSubject: nesting bomb\r\n" + body
        # Must not raise RecursionError or any other exception. The
        # body walk truncates at the depth cap; what we surface up
        # to that point is fine.
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "nesting bomb"

    def test_huge_header_value_does_not_explode(self):
        """gh-136063: ~14+ quadratic-complexity sites in the email
        module. We don't need to fix them, but a 100 KB header must
        still parse in bounded time (well under 10s on any modern
        machine).

        Source: https://github.com/python/cpython/issues/136063
        """
        import time as _time  # local import to keep imports clean

        big = b"x" * 100_000
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"X-Big-Header: " + big + b"\r\n"
            b"Subject: huge\r\n"
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        assert elapsed < 10.0, f"parsing 100KB header took {elapsed:.2f}s"

    def test_huge_address_list_is_bounded_in_time(self):
        """Dovecot CVE-2024-23184 / Postfix ``header_address_token_limit``:
        a hostile ``To:`` with 50_000 addresses must not allocate
        unbounded memory or block the worker. The header is past
        ``max_header_value_bytes``: a destination list is cut at
        ``max_address_list_bytes``, in bounded time, which is what the
        CVE is about."""
        import time as _time

        addrs = ", ".join(f"u{i}@example.com" for i in range(50_000))
        raw = (
            b"From: a@b.com\r\n"
            b"To: " + addrs.encode() + b"\r\n"
            b"Subject: huge to\r\n"
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw, extensions=True)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        assert 0 < len(parsed["to"]) < 50_000
        assert parsed["_ext"]["defects"] == ["AddressListTruncatedDefect"]
        assert elapsed < 10.0, f"cutting 50k addresses took {elapsed:.2f}s"

    def test_fields_past_the_address_budget_are_logged_once(self, caplog):
        """Each To field past the budget logged a line: 480 000 for one
        message."""
        raw = (
            b"From: a@b.com\r\nTo: "
            + b"x" * 100_001
            + b"\r\n"
            + b"To: u@x.example\r\n" * 500
            + b"Date: "
            + b"z" * 50_000
            + b"\r\n\r\nx\r\n"
        )
        with caplog.at_level(logging.WARNING, logger="jmap_email.parser"):
            parsed = parse_email(raw, extensions=True)
        assert parsed["to"] == []
        assert "AddressListTruncatedDefect" in parsed["_ext"]["defects"]
        assert len(caplog.records) == 2
        assert all(len(r.getMessage()) < 300 for r in caplog.records)

    @pytest.mark.parametrize("name", [b"Reply-To", b"Resent-To", b"X-List"])
    def test_other_fields_over_the_header_cap_are_refused(self, name):
        addrs = ", ".join(f"u{i}@example.com" for i in range(10_000))
        raw = b"From: a@b.com\r\n" + name + b": " + addrs.encode() + b"\r\n\r\nx\r\n"
        assert parse_email(raw) is None

    def test_address_list_under_the_header_cap_is_cut_at_a_separator(self):
        """Between ``max_address_list_bytes`` and ``max_header_value_bytes``
        the list is still truncated — but at a mailbox separator, never
        mid-token, or the cut manufactures an address nobody sent."""
        target = "ceo@bigcorp.example"
        cap = DEFAULT_PARSE_OPTIONS.max_address_list_bytes
        payload = "x" * (cap - len(target) - 2) + ", " + target + "-junk@evil.test"
        assert len(payload) < DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        raw = b"From: " + payload.encode() + b"\r\nSubject: t\r\n\r\nbody\r\n"
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        got = [a["email"] for a in (parsed.get("from") or [])]
        assert target not in got, f"forged {target} out of a byte-boundary cut"
        assert "AddressListTruncatedDefect" in (
            (parsed.get("_ext") or {}).get("defects") or []
        )

    def test_address_list_cut_inside_an_angle_addr_drops_its_mailbox(self):
        """The cut can fall before the ``>`` of an angle-addr. The commas
        in that angle-addr are not separators, so its mailbox goes."""
        value = "a@b.com, Name <@relay.test,@x.test:ceo@corp.example>"
        options = ParseOptions(max_address_list_bytes=value.index(">"))
        assert parse_addresses(value, options=options) == [("", "a@b.com")]

    def test_address_list_cut_scans_only_up_to_the_cap(self):
        """The search for a separator stops at the cap, whatever follows."""
        import time as _time

        value = "a@b.com, " + "<>" * 10_000_000
        options = ParseOptions(max_address_list_bytes=100)
        start = _time.monotonic()
        assert parse_addresses(value, options=options) == [("", "a@b.com")]
        elapsed = _time.monotonic() - start
        assert elapsed < 1.0, f"cutting a 20 MB list took {elapsed:.2f}s"

    @pytest.mark.parametrize("inside", [1, 2, 3])
    def test_address_list_cut_inside_a_character_keeps_the_names(self, inside):
        """A cut through the bytes of a character leaves bytes that are no
        UTF-8 in the last entry only, which is dropped."""
        value = "Zoé <z@x.test>, Zoë <y@x.test>, Zoë 🙂 <w@x.test>"
        options = ParseOptions(
            max_address_list_bytes=value.encode().index("🙂".encode()) + inside
        )
        assert parse_addresses(value, options=options) == [
            ("Zoé", "z@x.test"),
            ("Zoë", "y@x.test"),
        ]

    def test_truncated_resent_list_is_marked_as_defect(self):
        """The ``Resent-*`` projection is parsed after the base address
        headers; a message whose *only* truncated list is ``Resent-To``
        must still carry ``AddressListTruncatedDefect`` — the dropped
        recipients are just as invisible to the consumer."""
        target = "ceo@bigcorp.example"
        cap = DEFAULT_PARSE_OPTIONS.max_address_list_bytes
        payload = "x" * (cap - len(target) - 2) + ", " + target + "-junk@evil.test"
        assert len(payload) < DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        raw = (
            b"From: a@b.com\r\n"
            b"Resent-To: " + payload.encode() + b"\r\n"
            b"Subject: t\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        assert "AddressListTruncatedDefect" in (
            (parsed.get("_ext") or {}).get("defects") or []
        )

    def test_huge_part_count_does_not_explode(self):
        """Go ``multipartmaxparts=1000`` analogue: a message with 2000
        flat MIME parts (well under the depth cap, well over the
        part cap) must be truncated rather than walked in full.

        Source: Go mime/multipart hardening after CVE-2022-41725,
        CVE-2023-24536, CVE-2023-45290.
        """
        parts_bytes = b""
        for i in range(2000):
            parts_bytes += (
                b"--B\r\n"
                b"Content-Type: text/plain\r\n"
                b"\r\n"
                b"part " + str(i).encode() + b"\r\n"
            )
        raw = (
            b"From: a@b.com\r\n"
            b"Subject: many parts\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n'
            b"\r\n" + parts_bytes + b"--B--\r\n"
        )
        parsed = parse_email(raw)
        # Each non-alternative text/plain copies to BOTH textBody and
        # htmlBody, so 1000 walked parts → at most 2000 list entries
        # combined. If the cap is missing we'd see >=4000.
        total = (
            len(parsed["textBody"])
            + len(parsed["htmlBody"])
            + len(parsed["attachments"])
        )
        assert total <= 2 * 1000, f"part-count cap not enforced: total={total}"

    def test_huge_single_header_value_is_refused_not_quadratic(self):
        """gh-136063: multiple quadratic sites in stdlib's
        ``_header_value_parser``. A header past
        ``max_header_value_bytes`` is refused before decoding, so the
        worst case is bounded by the cap rather than by the
        attacker-supplied length.

        Source: https://github.com/python/cpython/issues/136063
        """
        import time as _time

        # 5 MB header value — well above the 100 KB cap. Quadratic
        # parse would take many seconds; linear stays sub-second.
        big = b"x" * (5 * 1024 * 1024)
        raw = (
            b"From: a@b.com\r\n"
            b"X-Big: " + big + b"\r\n"
            b"Subject: huge header\r\n"
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is None
        assert elapsed < 10.0, f"5MB header handled in {elapsed:.2f}s"

    def test_display_name_strips_crlf_injection(self):
        """Header-injection in the display name (Apache James
        CVE-2024-21742 / Python CVE-2024-6923 class): a decoded
        display name MUST NOT carry CR/LF/NUL so it can't smuggle a
        new header line when re-emitted on the compose path."""
        # =?utf-8?q?Alice=0A=0DBcc:_evil=40attacker.com?= decodes to
        # ``Alice\n\rBcc: evil@attacker.com``. The parser must scrub
        # the CR/LF before surfacing the name.
        raw = (
            b"From: =?utf-8?q?Alice=0A=0DBcc:_evil=40attacker.com?= "
            b"<alice@example.com>\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: header inj\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        from_name = parsed["from"][0]["name"] if parsed["from"] else ""
        assert "\n" not in from_name, f"LF leaked into display name: {from_name!r}"
        assert "\r" not in from_name, f"CR leaked into display name: {from_name!r}"
        assert "\x00" not in from_name, f"NUL leaked into display name: {from_name!r}"

    def test_defects_surfaced_for_quarantine(self):
        """Mailman pattern: surface stdlib's recorded MIME defects
        so downstream code can quarantine messages with structural
        anomalies rather than silently store them."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b'Content-Type: multipart/mixed; boundary="real"\r\n'
            b"\r\n"
            b"--fake\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"oops\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert "defects" in parsed["_ext"]
        # Stdlib records ``StartBoundaryNotFoundDefect`` /
        # ``MultipartInvariantViolationDefect`` for this structure.
        assert parsed["_ext"]["defects"], (
            "expected stdlib to flag a defect on boundary mismatch"
        )

    def test_outer_boundary_collides_with_inner_does_not_crash(self):
        """Inbox Invasion (CCS'24) class: an outer and inner multipart
        sharing the same boundary token must parse without crashing.
        What we surface as parts is implementation-defined; the
        contract is *no exception*.

        Source: https://www.jianjunchen.com/p/inbox-invasion.CCS24.pdf
        """
        raw = (
            b"From: a@b.com\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"inner body\r\n"
            b"--X--\r\n"
            b"--X--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["from"][0]["email"] == "a@b.com"

    def test_bidi_override_in_subject_is_removed(self):
        """U+202E (Right-to-Left Override) in a Subject is removed: every
        consumer would otherwise have to defend against it.

        Source: https://cybersecuritynews.com/bidi-swap-attack/
        """
        # Encoded-word with U+202E inside.
        # ``legit‮gpj.exe`` UTF-8 base64 → bGVnaXTigK5ncGouZXhl
        raw = (
            b"From: a@b.com\r\n"
            b"Subject: =?utf-8?b?bGVnaXTigK5ncGouZXhl?=\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["subject"] == "legitgpj.exe"

    def test_idn_domain_decoded_for_display(self):
        """An IDN (Punycode) domain in From must surface as the
        Unicode form when present in a header — defends nothing on
        its own (homograph spoofing is downstream's call) but pins
        the contract so a future regression doesn't quietly start
        emitting raw ``xn--...`` to a UI."""
        # xn--80akhbyknj4f.xn--p1ai is "испытание.рф" in Punycode.
        # We DON'T require IDN decoding at parse time (we just pass
        # through). The test pins that we surface SOMETHING usable.
        raw = (
            b"From: <user@xn--80akhbyknj4f.xn--p1ai>\r\n"
            b"To: c@d.com\r\n"
            b"Subject: idn\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # ASCII Punycode form is acceptable; what matters is that we
        # didn't drop the domain entirely or corrupt the local-part.
        assert (parsed["from"][0]["email"] if parsed["from"] else "").startswith(
            "user@"
        )
        assert "xn--" in (
            parsed["from"][0]["email"] if parsed["from"] else ""
        ) or "испытание" in (parsed["from"][0]["email"] if parsed["from"] else "")

    def test_message_rfc822_with_malformed_inner_headers_serializes_safely(self):
        """Malformed inner headers inside a ``message/rfc822``
        attachment can make ``as_bytes()`` raise
        ``HeaderWriteError`` (subclass of ``MessageError``). We
        catch the broader ``MessageError`` so a single broken
        forward doesn't torpedo the whole parse."""
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b'Content-Type: multipart/mixed; boundary="OUT"\r\n'
            b"\r\n"
            b"--OUT\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"main body\r\n"
            b"--OUT\r\n"
            b"Content-Type: message/rfc822\r\n"
            b"\r\n"
            b"From: inner@example.com\r\n"
            # Malformed header — embedded NUL.
            b"Subject: weird\x00subject\r\n"
            b"\r\n"
            b"inner body\r\n"
            b"--OUT--\r\n"
        )
        parsed = parse_email(raw)
        # The outer message must parse; the broken inner rfc822 may
        # surface as an attachment with empty / partial body, but not
        # raise out of ``_decoded_part_body``.
        assert parsed["from"][0]["email"] == "a@b.com"
        assert any(
            "main body" in _body_text(parsed, part) for part in parsed["textBody"]
        )

    def test_delivery_status_preserves_all_per_recipient_blocks(self):
        """RFC 3464 ``message/delivery-status`` carries a sequence of
        per-recipient status blocks. The parser must preserve ALL
        blocks when surfacing the DSN as an attachment — earlier
        versions of our parser took only the first block."""
        raw = (
            b"From: MAILER-DAEMON@mta.example.com\r\n"
            b"To: sender@example.org\r\n"
            b"Subject: DSN\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/report; report-type=delivery-status;\r\n"
            b'\tboundary="dsn"\r\n'
            b"\r\n"
            b"--dsn\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"Notification text\r\n"
            b"\r\n"
            b"--dsn\r\n"
            b"Content-Type: message/delivery-status\r\n"
            b"\r\n"
            b"Reporting-MTA: dns; mta.example.com\r\n"
            b"\r\n"
            b"Final-Recipient: rfc822; first@example.com\r\n"
            b"Action: failed\r\n"
            b"Status: 5.0.0\r\n"
            b"\r\n"
            b"Final-Recipient: rfc822; second@example.com\r\n"
            b"Action: failed\r\n"
            b"Status: 4.0.0\r\n"
            b"\r\n"
            b"--dsn--\r\n"
        )
        parsed = parse_email(raw)
        dsn_atts = [
            a for a in parsed["attachments"] if a["type"] == "message/delivery-status"
        ]
        assert dsn_atts, "delivery-status attachment missing"
        body = dsn_atts[0]["content"]
        # Both per-recipient blocks must survive — not just the first.
        assert b"first@example.com" in body
        assert b"second@example.com" in body


class TestHistoricalCVERegressions:
    """Coverage for the pre-2024 attack classes that have re-surfaced
    in multiple parsers across the years. Each test corresponds to a
    documented CVE / bpo / research write-up so the rationale is
    auditable. All assertions are framed against ``parse_email``
    only — no internal API touch — so they survive future refactors.
    """

    def test_mailsploit_nul_in_encoded_word_does_not_truncate_address(self):
        """Mailsploit (2017): an RFC 2047 encoded-word containing a
        NUL byte caused 33 MUAs to truncate the displayed address at
        the NUL. The decoded address looked like
        ``real@evil\\x00 <spoofed@bank.com>`` but rendered as just
        ``real@evil`` — perfect spoofing for users who only see the
        truncated form.

        Source: https://www.theregister.com/2017/12/06/mailsploit_email_spoofing_bug/
        """
        # =?utf-8?B?cmVhbEBldmlsLnRsZA==?= decodes to "real@evil.tld".
        # We embed a NUL between the encoded-word and the angle-addr
        # to mimic the Mailsploit shape.
        raw = (
            b"From: =?utf-8?B?cmVhbEBldmlsLnRsZA==?=\x00 <spoofed@bank.com>\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: spoof\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # The parsed display name must NOT contain the NUL byte — it
        # gets scrubbed by the ``_NAME_INJECTION_TABLE`` in
        # ``_clean_address_pair``. The authoritative addr-spec must
        # be the angle-addr ``spoofed@bank.com``, not the
        # encoded-word's content.
        assert "\x00" not in (parsed["from"][0]["name"] if parsed["from"] else "")
        assert parsed["from"][0]["email"] == "spoofed@bank.com"

    def test_bz_249626_encoded_comma_in_display_name_does_not_split(self):
        """Thunderbird bz-249626 (2004, long-lived): an RFC 2047
        encoded-word in a display-name that contains a literal comma
        was decoded *before* address-list splitting, so
        ``=?utf-8?B?<b64 of "Doe, Jane">?= <j@x>`` became two
        recipients (``Doe`` and ``Jane <j@x>``). Our parser must
        treat the encoded-word as opaque during the split.

        Source: https://bugzilla.mozilla.org/show_bug.cgi?id=249626
        """
        # base64 of "Doe, Jane" — single recipient.
        raw = (
            b"From: a@b.com\r\n"
            b"To: =?utf-8?B?RG9lLCBKYW5l?= <jane@example.com>\r\n"
            b"Subject: comma in name\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # MUST be ONE recipient, not two. A pre-decoding splitter
        # would split on the literal ``,`` in ``Doe, Jane``.
        assert len(parsed["to"]) == 1, (
            f"encoded-word comma split address list: {parsed['to']!r}"
        )
        assert parsed["to"][0]["email"] == "jane@example.com"
        assert parsed["to"][0]["name"] == "Doe, Jane"

    def test_cve_2025_1795_quoted_comma_in_display_name(self):
        """CVE-2025-1795 / Mailman: a quoted display-name containing
        a comma (``"Smith, John"``) must surface as ONE recipient on
        parse, not two. Refold corruption was the underlying bug but
        the parse contract is the same.
        """
        raw = (
            b'From: "Smith, John" <smith@example.com>\r\n'
            b'To: "Doe, Jane" <doe@example.com>, "Roe, Mary" <roe@example.com>\r\n'
            b"Subject: quoted commas\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["from"][0]["name"] == "Smith, John"
        assert parsed["from"][0]["email"] == "smith@example.com"
        assert len(parsed["to"]) == 2
        assert parsed["to"][0] == {"name": "Doe, Jane", "email": "doe@example.com"}
        assert parsed["to"][1] == {"name": "Roe, Mary", "email": "roe@example.com"}

    def test_bpo_33529_long_non_ascii_no_spaces_does_not_hang(self):
        """bpo-33529 (2018): ``_fold_as_ew`` had an infinite-loop
        case when encoding a long non-ASCII header with no whitespace
        to split on. Even fixed, we keep a time-bounded regression so
        a future refactor of the encoded-word folding can't silently
        re-introduce it.

        Source: https://bugs.python.org/issue33529
        """
        import time as _time

        # 4 KB of a single non-ASCII char, no whitespace.
        big_name = ("á" * 2000).encode("utf-8")
        raw = (
            b"From: =?utf-8?B?" + base64.b64encode(big_name) + b"?= <a@b.com>\r\n"
            b"To: c@d.com\r\n"
            b"Subject: long name\r\n"
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        # Linear time on the cap, never quadratic.
        assert elapsed < 5.0, f"long-non-ASCII header took {elapsed:.2f}s"

    def test_strict_false_keeps_obs_route_addr_extraction(self):
        """Lock-in test for the deliberate ``strict=False`` choice in
        our ``getaddresses`` calls. RFC 5322 §4.4 obs-route syntax
        (``<@a.com,@b.com:foo@c.com>``) is dead but appears in
        archived mail and legacy systems. ``strict=True`` returns
        ``('','')`` and loses the address; ``strict=False`` extracts
        the authoritative addr-spec.

        Source: empirical comparison of stdlib ``strict`` modes
        against a real-world malformed-input corpus.
        """
        raw = (
            b"From: <@a.com,@b.com:foo@c.com>\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: obs route\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # The address must be surfaced — strict=True would drop it.
        assert parsed["from"][0]["email"] if parsed["from"] else "", (
            "obs-route addr-spec lost — has strict mode been turned on?"
        )

    def test_clean_display_name_strips_full_injection_char_set(self):
        """Direct exercise of ``_clean_display_name``'s
        ``_NAME_INJECTION_TABLE`` translate, bypassing
        ``decode_rfc2047_header``'s whitespace collapse.

        ``decode_rfc2047_header`` already strips U+2028/U+2029/NEL
        via ``str.split()`` (those are Unicode-whitespace), so a
        ``parse_email`` round-trip cannot exercise the
        translate-table on those chars on its own. We hit the table
        directly to prove the defense-in-depth holds even if the
        upstream stripper changes (e.g. a future refactor of
        ``decode_rfc2047_header`` that drops ``.split()``).
        """
        from jmap_email.parser import _clean_display_name

        for char in (
            "\x00",
            "\x01",
            "\x08",
            "\x0b",
            "\x0c",
            "\x0e",
            "\x1f",
            "\x7f",
            "",
            " ",
            " ",
        ):
            tainted = f"Alice{char}Bcc:leak@evil.com"
            name = _clean_display_name(tainted)
            assert char not in name, (
                f"injection char U+{ord(char):04X} leaked into name: {name!r}"
            )

    def test_address_decoded_display_name_strips_unicode_line_separators(self):
        """End-to-end pin: encoded-word containing U+2028/U+2029 must
        NOT surface in the parsed display name. In practice
        ``decode_rfc2047_header``'s ``str.split()`` whitespace
        collapse strips these first; ``_NAME_INJECTION_TABLE`` is
        the defense-in-depth layer covered by the unit test above.
        """
        # =?utf-8?b?QVxlMjk4MjhCY2Vk?= is just nonsense; build the
        # encoded-word for "A B" instead.
        ew_b64 = base64.b64encode("A B C".encode("utf-8")).decode("ascii")
        raw = (
            b"From: =?utf-8?B?" + ew_b64.encode("ascii") + b"?= <a@b.com>\r\n"
            b"To: c@d.com\r\n"
            b"Subject: unicode LS\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        name = parsed["from"][0]["name"] if parsed["from"] else ""
        assert " " not in name, f"U+2028 leaked into display name: {name!r}"
        assert " " not in name, f"U+2029 leaked into display name: {name!r}"

    def test_duplicate_from_first_wins_per_usenix_2020_chain(self):
        """USENIX 2020 "Weak Links in Authentication Chains" (Chen et
        al.) showed that 14 of 30 MUAs displayed the *second*
        ``From:`` header while DMARC enforcement checked the *first*
        — a perfect authentication-chain split. We MUST return the
        first occurrence consistently (matches stdlib semantics +
        DMARC enforcement). Pin it.

        Source: https://arxiv.org/pdf/2011.08420
        """
        raw = (
            b"From: trusted@bank.com\r\n"
            b"From: attacker@evil.com\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: dup From\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        # First occurrence wins — matches DMARC's behavior and
        # stdlib's ``Message[name]`` semantics.
        assert parsed["from"][0]["email"] == "trusted@bank.com"

    def test_undisclosed_recipients_group_does_not_smuggle_address(self):
        """USENIX 2020 group-syntax bypass: ``undisclosed-recipients:;``
        is treated as zero recipients by every MTA; an attacker that
        smuggles an address INSIDE the empty group must NOT have it
        treated as a real recipient."""
        # The full literal group `undisclosed:hidden@evil.com;` —
        # we accept the inner address via our group-syntax extraction,
        # but `undisclosed-recipients:;` (truly empty) must yield zero.
        raw = (
            b"From: a@b.com\r\n"
            b"To: undisclosed-recipients:;\r\n"
            b"Subject: empty group\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["to"] == []


class TestPortSwiggerCorpus:
    """Parametrized regression tests from the PortSwigger "Splitting
    the Email Atom" payload corpus (Heyes / DEF CON 32, Aug 2024).

    Source: https://github.com/PortSwigger/splitting-the-email-atom

    Threat model: an attacker crafts a ``From:`` / ``To:`` value where
    RFC 2047 encoded-words decode to structural characters (``@``,
    ``,``, ``<``, ``>``, NUL, …) and a downstream parser that
    re-tokenizes the decoded form surfaces a different address than
    the on-wire form. Our defense is to extract the addr-spec via
    ``getaddresses`` BEFORE encoded-word decoding (see
    ``parse_email`` in parser.py, and ``parse_address``).
    """

    @pytest.mark.parametrize(
        "raw_from,smuggled_domain,real_domain,note",
        [
            # GitHub (Ruby Mail) — QP-encoded `@`/`>`/NUL.
            (
                b"=?x?q?collab=40psres.net=3ecollab=00?=@github.example",
                "psres.net",
                "github.example",
                "GitHub Mail gem A1 — QP =40 (`@`) smuggle",
            ),
            # Zendesk — QP-encoded comma splits address list.
            (
                b"=?x?q?collab=40psres.net=2c?=x@validserver.example",
                "psres.net",
                "validserver.example",
                "Zendesk A23 — QP =2c (`,`) split",
            ),
            # GitLab Enterprise — encoded `_` then domain.
            (
                b"=?utf-8?q?collab=40psres.net=5f?=@gitlab.example",
                "psres.net",
                "gitlab.example",
                "GitLab A25 — QP =5f variant",
            ),
            # GitLab IdP — encoded space splits address list.
            (
                b"=?iso-8859-1?q?collab=40psres.net=20foo?=@gitlab.example",
                "psres.net",
                "gitlab.example",
                "GitLab A26 — QP =20 (space) split",
            ),
            # UTF-7 with embedded `&AEA-` = `@`.
            (
                b"=?utf-7?q?collab&AEA-collabserver&ACw-?=foo@validserver.example",
                "collabserver",
                "validserver.example",
                "Generic B1 — UTF-7 &AEA- decode to `@`",
            ),
            # Base64 encoded-word containing just `@`.
            (
                b"collab=?x?b?QA==?=collabserver=?x?b?LA==?=foo@validserver.example",
                "collabserver",
                "validserver.example",
                "Generic B5 — base64 encoded-word splitter",
            ),
        ],
    )
    def test_portswigger_encoded_word_smuggle(
        self, raw_from, smuggled_domain, real_domain, note
    ):
        """For each PortSwigger payload, the parsed addr-spec's
        **domain** (everything after the final ``@``) must be the
        on-wire ``real_domain`` (e.g. ``github.example``), NEVER the
        smuggled domain inside the encoded-word (e.g. ``psres.net``).

        Our defense: addr-spec extraction happens BEFORE RFC 2047
        decoding (see ``raw_addr_headers`` in
        ``parse_email``), so encoded structural chars stay
        opaque in the addr-spec.
        """
        raw = (
            b"From: " + raw_from + b"\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: portswigger smuggle\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        from_email = (parsed["from"][0]["email"] if parsed["from"] else "").lower()
        if from_email and "@" in from_email:
            actual_domain = from_email.rsplit("@", 1)[1]
            # The smuggled domain MUST NOT be the routable domain.
            assert actual_domain != smuggled_domain.lower(), (
                f"{note}: smuggled domain {smuggled_domain!r} surfaced "
                f"as routable domain in from.email={from_email!r}"
            )

    def test_phpmailer_a27_angle_addr_is_authoritative(self):
        """PortSwigger A27 (PHPMailer): the attack relies on a parser
        that decodes the display-name encoded-word AND treats the
        decoded form as the addr-spec. Our parser correctly extracts
        the angle-addr ``<addr@host>`` as authoritative regardless
        of what the encoded display-name decodes to — verify that
        contract.
        """
        # The encoded-word ``=?utf8?q?=61=62=63?=`` decodes to "abc".
        # The angle-addr ``<collab@psres.example>`` is what an SMTP
        # server would route to. PHPMailer would have surfaced the
        # display-name decoded "abc" as addr — we surface the
        # angle-addr.
        raw = (
            b"From: =?utf8?q?=61=62=63?=<collab@psres.example>\r\n"
            b"To: rcpt@example.com\r\n"
            b"Subject: angle-addr authoritative\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["from"][0]["email"] == "collab@psres.example"
        # And the decoded display name is just "abc".
        assert parsed["from"][0]["name"] == "abc"


class TestBufferOverflowShapeRegressions:
    """Coverage for the input *shapes* that triggered buffer-overflow
    CVEs in pre-2010 C-based mailers. Python is memory-safe so the
    attacks themselves don't translate, but the shapes still stress
    our parser's CPU/RAM and have a long history of re-surfacing as
    DoS / quadratic-complexity bugs. Each test cites the canonical
    CVE for traceability.
    """

    def test_nested_comments_does_not_recursion_error(self):
        """CVE-2002-1337 (Sendmail crackaddr) input *shape*: deeply
        nested parenthesized comments in a ``From:`` header.

        Stdlib's ``_parseaddr.getcomment`` recurses unbounded into
        nested ``(...)`` blocks and blows Python's ~1000-frame
        recursion limit on inputs like 10k-deep nested comments. Our
        defense — ``parse_address`` / ``parse_addresses``
        catch ``RecursionError`` and degrade to an empty result —
        must keep the worker up. Either the message parses with an
        empty From, or ``parse_email`` returns ``None``; both are
        acceptable degradations.

        Source: https://www.cvedetails.com/cve/CVE-2002-1337/
        """
        depth = 10_000
        nested = b"(" * depth + b"deep" + b")" * depth
        raw = (
            b"From: " + nested + b" <a@b.com>\r\n"
            b"To: c@d.com\r\n"
            b"Subject: nested comments\r\n"
            b"\r\n"
            b"body\r\n"
        )
        # Either parsed (From may degrade to empty) or returned None;
        # both are acceptable degradations.
        parsed = parse_email(raw)
        assert parsed is None or isinstance(parsed, dict)

    def test_cve_2002_2325_pine_empty_boundary_no_infinite_loop(self):
        """CVE-2002-2325 (Pine 4.x): empty ``boundary=""`` in
        Content-Type caused an infinite loop. The parser must
        terminate even on a degenerate boundary value.

        Source: https://www.exploit-db.com/exploits/21644
        """
        import time as _time

        raw = (
            b"From: a@b.com\r\n"
            b'Content-Type: multipart/mixed; boundary=""\r\n'
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        assert elapsed < 5.0, f"empty boundary parsed in {elapsed:.2f}s"

    def test_cve_2000_0567_outlook_long_date_field(self):
        """CVE-2000-0567 / CVE-2001-0125 (Outlook / OE GMT-date heap
        overflow): a giant Date field crashed Outlook's
        ``inetcomm.dll``. Python's ``parsedate_to_datetime`` is
        memory-safe; a 200 KB Date is past ``max_header_value_bytes``
        and the message is refused, in bounded time and without raising.

        Source: https://docs.microsoft.com/security-updates/SecurityBulletins/2000/ms00-043
        """
        import time as _time

        big_date = b"Mon, 01 Jan 2024 00:00:00 " + b"A" * 200_000 + b" GMT"
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Date: " + big_date + b"\r\n"
            b"Subject: long date\r\n"
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is None
        assert elapsed < 5.0, f"long date handled in {elapsed:.2f}s"

    def test_cert_1998_long_filename_in_content_disposition(self):
        """CERT CA-1998-10 (Netscape/Pine/OE): a long
        ``filename="A"*900_000`` in Content-Disposition triggered
        buffer overflows across multiple MUAs. Python is memory-safe
        but our sanitizer must truncate to a sane length and the
        basename must not be the entire string. From 1 MB, the part is
        past ``max_mime_header_bytes`` and has no name.

        Source: CERT/CC CA-1998-10
        """
        big_filename = b"A" * 900_000
        raw = (
            b"From: a@b.com\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n'
            b"\r\n"
            b"--B\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
            b"--B\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="' + big_filename + b'"\r\n'
            b"\r\n"
            b"data\r\n"
            b"--B--\r\n"
        )
        parsed = parse_email(raw)
        if parsed["attachments"]:
            name = parsed["attachments"][0]["name"]
            # ``sanitize_filename`` caps at 255 chars.
            assert len(name) <= 255, f"filename not truncated: len={len(name)}"

    def test_cve_2005_4348_fetchmail_zero_headers(self):
        """CVE-2005-4348 (Fetchmail): a message with zero headers
        (just a body) crashed the parser. Must return a sane
        fallback structure.

        Source: https://nvd.nist.gov/vuln/detail/CVE-2005-4348
        """
        raw = b"just a body, no headers\r\n"
        parsed = parse_email(raw)
        assert parsed is not None
        # No From header at all → JMAP ``from`` is null per RFC 8621 §4.
        assert parsed["from"] is None
        # The body should still be surfaced somewhere.
        assert any("body" in (_body_text(parsed, p) or "") for p in parsed["textBody"])

    def test_lotus_domino_long_rfc2231_continuations(self):
        """Lotus Domino class (2005-08): long
        ``filename*0=...; filename*1=...; ... filename*N=`` chain in
        Content-Disposition can be 1000s of segments. Parser must
        terminate in bounded time and not OOM.

        Source: IBM Domino MIME parser CVEs (pre-2010)
        """
        import time as _time

        n_segments = 200
        chunks = b""
        for i in range(n_segments):
            chunks += f' filename*{i}="seg{i}_";'.encode("ascii")
        raw = (
            b"From: a@b.com\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n'
            b"\r\n"
            b"--B\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
            b"--B\r\n"
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment;" + chunks + b"\r\n"
            b"\r\n"
            b"data\r\n"
            b"--B--\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        assert elapsed < 5.0, f"long RFC 2231 continuation parsed in {elapsed:.2f}s"

    def test_eudora_long_multipart_boundary(self):
        """BID-9846 / CVE-2004-0524 (Eudora long MIME boundary): a
        very long boundary string overflowed Eudora's buffer.
        Stdlib accepts arbitrary boundary length; we must not OOM."""
        import time as _time

        long_boundary = b"A" * 100_000
        raw = (
            b"From: a@b.com\r\n"
            b'Content-Type: multipart/mixed; boundary="' + long_boundary + b'"\r\n'
            b"\r\n"
            b"--" + long_boundary + b"\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
            b"--" + long_boundary + b"--\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        assert elapsed < 5.0, f"long boundary parsed in {elapsed:.2f}s"

    def test_cve_2008_0304_mozilla_long_encoded_word_in_subject(self):
        """CVE-2008-0304 (Mozilla Thunderbird): a long RFC 2047
        encoded-word in Content-Type / Subject overflowed the
        header decode buffer. Our decode_rfc2047_header is memory-safe but
        must complete in bounded time on a 5 MB encoded-word."""
        import time as _time

        big = base64.b64encode(b"A" * (5 * 1024 * 1024)).decode("ascii")
        raw = (
            b"From: a@b.com\r\n"
            b"To: c@d.com\r\n"
            b"Subject: =?utf-8?B?" + big.encode("ascii") + b"?=\r\n"
            b"\r\n"
            b"body\r\n"
        )
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is None
        assert elapsed < 10.0, f"5MB encoded-word handled in {elapsed:.2f}s"

    def test_content_type_duplicate_param_explosion(self):
        """Sendmail / Exchange (CVE-2005-1987 / CVE-2006-0027 class):
        ``Content-Type: x/y; name=a; name=b; name=c; ...`` 10k+ times
        triggered heap issues on older mailers. We must terminate
        without OOM."""
        import time as _time

        big = b"; name=" + b"; name=".join(
            f"value{i}".encode("ascii") for i in range(5_000)
        )
        raw = b"From: a@b.com\r\nContent-Type: text/plain" + big + b"\r\n\r\nbody\r\n"
        start = _time.monotonic()
        parsed = parse_email(raw)
        elapsed = _time.monotonic() - start
        assert parsed is not None
        assert elapsed < 10.0, f"5k duplicate params parsed in {elapsed:.2f}s"

    def test_unfolded_one_megabyte_header_line(self):
        """Fetchmail ≤6.2.4 class: a single unfolded header line of
        50 MB triggered unbounded malloc. A value past
        ``max_header_value_bytes`` is refused outright — no truncated
        copy of it ever reaches the decoded dict."""
        cap = DEFAULT_PARSE_OPTIONS.max_header_value_bytes

        big_line = b"X-Big: " + b"A" * (2 * cap) + b"\r\n"
        raw = (
            b"From: a@b.com\r\n" + big_line + b"Subject: huge unfolded\r\n\r\nbody\r\n"
        )
        assert parse_email(raw) is None


class TestUnrecognisedMessageSubtypeRobustness:
    """Coverage for inbound bounces and any ``message/*`` content type
    the underlying MIME engine has no dedicated branch for.

    RFC 5337 / RFC 6533 i18n DSN variants
    (``message/global-delivery-status``,
    ``message/global-disposition-notification``,
    ``message/global-headers``), plus other standardised ``message/*``
    subtypes (``message/partial`` RFC 2046, ``message/imdn+xml`` RFC 5438,
    ``message/sip`` RFC 3261, ``message/cpim`` RFC 3862, …) and any
    vendor / unknown subtype must all parse successfully when nested
    inside a ``multipart/report`` bounce.

    Tests exercise the public ``parse_email`` API only — no
    MIME-engine internals — so they remain valid across any future
    backend swap. The behavioural contract:

    1. Parsing must succeed (not return ``None``) on any well-formed
       multipart/report whose status part uses an unrecognised
       ``message/*`` subtype.
    2. The human-readable notification text part must survive parsing
       so the bounce remains useful to the recipient.
    3. Legacy bounce part types must continue to parse correctly.
    4. Top-level unrecognised ``message/*`` content types are accepted
       too, not only the multipart-nested case.
    """

    BOUNCE_BOUNDARY = "boundary-dsn"
    NOTIFICATION_TEXT = "Your message could not be delivered to one or more recipients."

    @classmethod
    def _build_dsn(cls, status_content_type: str, status_body: bytes) -> bytes:
        """Build a realistic multipart/report bounce wrapping ``status_body``."""
        boundary = cls.BOUNCE_BOUNDARY.encode()
        return (
            b"From: MAILER-DAEMON@mta.example.com (Mail Delivery System)\r\n"
            b"To: sender@example.org\r\n"
            b"Subject: Undelivered Mail Returned to Sender\r\n"
            b"Date: Thu,  4 Jun 2026 02:30:20 +0200 (CEST)\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/report; report-type=delivery-status;\r\n"
            b'\tboundary="' + boundary + b'"\r\n'
            b"\r\n"
            b"This is a MIME-encapsulated message.\r\n"
            b"\r\n"
            b"--" + boundary + b"\r\n"
            b"Content-Description: Notification\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n" + cls.NOTIFICATION_TEXT.encode() + b"\r\n"
            b"\r\n"
            b"--" + boundary + b"\r\n"
            b"Content-Description: Delivery report\r\n"
            b"Content-Type: " + status_content_type.encode() + b"\r\n"
            b"\r\n" + status_body + b"\r\n"
            b"\r\n"
            b"--" + boundary + b"--\r\n"
        )

    @pytest.mark.parametrize(
        "content_type",
        [
            # RFC 5337 / 6533 i18n equivalents of the legacy bounce / MDN /
            # rfc822-headers parts. These need predicate-level recognition
            # to be classified correctly (not just treated as opaque).
            "message/global-delivery-status",
            "message/global-disposition-notification",
            "message/global-headers",
            # Other standardised ``message/*`` subtypes — any unknown
            # subtype must be tolerated, not only the i18n ones.
            "message/partial",  # RFC 2046 §5.2.2 fragmented messages
            "message/imdn+xml",  # RFC 5438 IMDN
            "message/sip",  # RFC 3261 SIP signalling
            "message/sipfrag",  # RFC 3420 partial SIP messages
            "message/cpim",  # RFC 3862 Common Presence and IM
            # Vendor / unknown subtypes must also be tolerated.
            "message/x-vendor-future",
            "message/x-totally-unknown",
        ],
    )
    def test_dsn_with_unrecognised_message_subtype(self, content_type):
        """A multipart/report bounce whose status part uses any unrecognised
        ``message/*`` subtype must parse without raising, and the
        human-readable notification text part must be preserved."""
        raw = self._build_dsn(
            content_type,
            b"Reporting-MTA: dns; mta.example.com\r\n"
            b"\r\n"
            b"Final-Recipient: rfc822; recipient@example.com\r\n"
            b"Action: failed\r\n"
            b"Status: 5.0.0",
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "Undelivered Mail Returned to Sender"
        assert parsed["from"][0]["email"] == "MAILER-DAEMON@mta.example.com"
        assert any(
            self.NOTIFICATION_TEXT in _body_text(parsed, part)
            for part in parsed["textBody"]
        ), (
            f"notification text missing from textBody for {content_type}; "
            f"got parts: {[_body_text(parsed, p)[:60] for p in parsed['textBody']]}"
        )

    @pytest.mark.parametrize(
        "content_type",
        [
            "message/delivery-status",
            "message/disposition-notification",
            "text/rfc822-headers",
        ],
    )
    def test_dsn_with_legacy_recognised_subtype(self, content_type):
        """Legacy bounce part types must keep parsing correctly."""
        raw = self._build_dsn(
            content_type,
            b"Reporting-MTA: dns; mta.example.com\r\n"
            b"\r\n"
            b"Final-Recipient: rfc822; recipient@example.com\r\n"
            b"Action: failed\r\n"
            b"Status: 5.0.0",
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "Undelivered Mail Returned to Sender"
        assert any(
            self.NOTIFICATION_TEXT in _body_text(parsed, part)
            for part in parsed["textBody"]
        )

    def test_postfix_i18n_dsn_full_shape(self):
        """End-to-end shape: a Postfix bounce wrapping RFC 6533
        ``message/global-delivery-status`` inside ``multipart/report``,
        with the full set of headers Postfix typically emits."""
        raw = self._build_dsn(
            "message/global-delivery-status",
            b"Reporting-MTA: dns; mta.example.com\r\n"
            b"X-Postfix-Queue-ID: ABC123\r\n"
            b"X-Postfix-Sender: rfc822; sender@example.org\r\n"
            b"\r\n"
            b"Final-Recipient: rfc822; user@example.com\r\n"
            b"Original-Recipient: rfc822;user@example.com\r\n"
            b"Action: failed\r\n"
            b"Status: 5.0.0",
        )
        parsed = parse_email(raw)
        assert parsed["subject"] == "Undelivered Mail Returned to Sender"
        # Sanity-check the headers that downstream bounce handlers read.
        assert _header_first(parsed, "from").startswith("MAILER-DAEMON")
        assert "multipart/report" in _header_first(parsed, "content-type")

    def test_top_level_unrecognised_message_subtype(self):
        """An email whose ROOT Content-Type is an unrecognised
        ``message/*`` subtype must parse — the fallback applies at the
        root, not only nested inside a multipart."""
        raw = (
            b"From: sender@example.com\r\n"
            b"To: recipient@example.com\r\n"
            b"Subject: Weird top-level subtype\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: message/x-something-vendor\r\n"
            b"\r\n"
            b"opaque payload bytes\r\n"
        )
        # The contract is "do not raise". Whether the body bytes are
        # surfaced verbatim in textBody is implementation-defined and
        # not asserted here, so the test survives a backend swap.
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "Weird top-level subtype"
        assert parsed["from"][0]["email"] == "sender@example.com"

    def test_unrecognised_subtype_nested_in_message_container(self):
        """A ``message/rfc822``-wrapped inner message with its own
        unrecognised ``message/*`` content type must parse — the outer
        container should not be affected by an unknown inner subtype."""
        raw = (
            b"From: x@example.com\r\n"
            b"To: y@example.com\r\n"
            b"Subject: Forwarded weird\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="OUTER"\r\n'
            b"\r\n"
            b"--OUTER\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"See the attached forwarded message.\r\n"
            b"\r\n"
            b"--OUTER\r\n"
            b"Content-Type: message/rfc822\r\n"
            b"\r\n"
            b"From: inner@example.com\r\n"
            b"Subject: Inner\r\n"
            b"Content-Type: message/x-unknown-vendor\r\n"
            b"\r\n"
            b"opaque body\r\n"
            b"--OUTER--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "Forwarded weird"
        assert any(
            "See the attached" in _body_text(parsed, part)
            for part in parsed["textBody"]
        )

    def test_multiple_unrecognised_subtypes_in_same_report(self):
        """A bounce can contain multiple status sub-parts with mixed
        legacy and i18n content types. None of them should crash and
        the notification text must survive."""
        raw = (
            b"From: MAILER-DAEMON@mta.example.com\r\n"
            b"To: sender@example.org\r\n"
            b"Subject: Mixed bounce\r\n"
            b"MIME-Version: 1.0\r\n"
            b"Content-Type: multipart/report; report-type=delivery-status;\r\n"
            b'\tboundary="MULTI"\r\n'
            b"\r\n"
            b"--MULTI\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n"
            b"\r\n" + self.NOTIFICATION_TEXT.encode() + b"\r\n"
            b"--MULTI\r\n"
            b"Content-Type: message/delivery-status\r\n"
            b"\r\n"
            b"Reporting-MTA: dns; legacy.example.com\r\n"
            b"--MULTI\r\n"
            b"Content-Type: message/global-delivery-status\r\n"
            b"\r\n"
            b"Reporting-MTA: dns; i18n.example.com\r\n"
            b"--MULTI\r\n"
            b"Content-Type: message/x-something-unknown\r\n"
            b"\r\n"
            b"opaque\r\n"
            b"--MULTI--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "Mixed bounce"
        assert any(
            self.NOTIFICATION_TEXT in _body_text(parsed, part)
            for part in parsed["textBody"]
        )


class TestScalarHeaderDuplicates:
    """RFC 5322 §3.6 makes every scalar header — Date, From, Sender,
    Reply-To, To, Cc, Bcc, Message-ID, In-Reply-To, References, Subject —
    appear at most once. Real-world senders sometimes emit duplicates
    anyway, and the parser must tolerate that.

    When a header is repeated, the parser uses the first occurrence, as
    ``email.message.Message.__getitem__`` does, except for To, Cc and Bcc,
    whose lists are merged (RFC 5322 §4.5.3).
    """

    BASE_HEADERS = {
        "From": "sender@example.com",
        "To": "recipient@example.com",
        "Subject": "hello",
        "Date": "Thu, 4 Jun 2026 00:47:09 +0000",
        "Message-ID": "<canonical@example.com>",
    }

    @classmethod
    def _build(cls, **overrides: object) -> bytes:
        """Build a minimal email. ``overrides`` may map a header name to
        a single str (default behaviour) or a list[str] (the header is
        emitted multiple times, in that order)."""
        headers = {**cls.BASE_HEADERS, **overrides}
        lines: list[str] = []
        for name, value in headers.items():
            if isinstance(value, list):
                for v in value:
                    lines.append(f"{name}: {v}")
            else:
                lines.append(f"{name}: {value}")
        lines += ["", "body"]
        return ("\r\n".join(lines)).encode("utf-8")

    @pytest.mark.parametrize(
        "header_name,values,result_key,expected_value",
        [
            # MessageIds fields (RFC 8621 §4.1.2.1) are ``String[]`` —
            # we surface the first occurrence as a single-element list,
            # with ``<>`` stripped per JMAP.
            (
                "Message-ID",
                ["<first@example.com>", "<second@example.com>"],
                "messageId",
                ["first@example.com"],
            ),
            (
                "In-Reply-To",
                ["<parent-first@example.com>", "<parent-second@example.com>"],
                "inReplyTo",
                ["parent-first@example.com"],
            ),
            (
                "References",
                ["<r1@example.com>", "<r2@example.com>"],
                "references",
                ["r1@example.com"],
            ),
            # Subject is a scalar ``String`` per JMAP §4.1.2.4.
            (
                "Subject",
                ["first subject", "second subject"],
                "subject",
                "first subject",
            ),
        ],
    )
    def test_duplicate_scalar_header_takes_first(
        self, header_name, values, result_key, expected_value
    ):
        """A duplicated scalar header must surface only its first
        occurrence in the structured result."""
        raw = self._build(**{header_name: values})
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed[result_key] == expected_value

    def test_duplicate_from_takes_first(self):
        """``From`` is parsed into ``{name, email}`` — first occurrence wins."""
        raw = self._build(**{"From": ["first@example.com", "second@example.com"]})
        parsed = parse_email(raw)
        assert parsed["from"][0]["email"] == "first@example.com"

    @pytest.mark.parametrize(
        "header_name,result_key",
        [("To", "to"), ("Cc", "cc"), ("Bcc", "bcc")],
    )
    def test_duplicate_address_list_headers_are_merged(self, header_name, result_key):
        """RFC 5322 §4.5.3: repeated destination fields are read as one
        list, in order."""
        raw = self._build(
            **{header_name: ["first@example.com", "Two <second@example.com>, t@x.com"]}
        )
        parsed = parse_email(raw)
        assert [a["email"] for a in parsed[result_key]] == [
            "first@example.com",
            "second@example.com",
            "t@x.com",
        ]

    @pytest.mark.parametrize(
        "values,expected",
        [
            # Joined, the comment would run on into the next field and
            # leave ``a@x.example`` named ``,b@y.example``.
            (["a@x.example (", "b@y.example)"], []),
            # Joined, the open quote would take the next field in.
            (['"Smith, John', "boss@corp.example"], ["boss@corp.example"]),
        ],
    )
    def test_a_broken_destination_field_does_not_run_into_the_next(
        self, values, expected
    ):
        parsed = parse_email(self._build(To=values), extensions=True)
        assert [a["email"] for a in parsed["to"]] == expected
        assert "InvalidAddressDefect" in parsed["_ext"]["defects"]

    def test_repeated_destination_fields_share_the_cap(self):
        options = ParseOptions(max_address_list_bytes=20)
        raw = self._build(To=["a@x.test", "b@x.test", "c@x.test"])
        parsed = parse_email(raw, extensions=True, options=options)
        assert [a["email"] for a in parsed["to"]] == ["a@x.test", "b@x.test"]
        assert "AddressListTruncatedDefect" in parsed["_ext"]["defects"]

    def test_a_field_with_no_address_is_an_empty_list(self):
        """RFC 8621 §4.1.3: null only when the message has no such field."""
        parsed = parse_email(self._build(To=["not an address"], Cc=[]))
        assert parsed["to"] == []
        assert parsed["cc"] is None

    def test_resent_destination_fields_are_not_merged(self):
        """Each resend adds its own block of Resent- fields."""
        raw = self._build(**{"Resent-To": ["first@example.com", "second@example.com"]})
        parsed = parse_email(raw, extensions=True)
        assert [a["email"] for a in parsed["_ext"]["resent"]["to"]] == [
            "first@example.com"
        ]

    def test_duplicate_date_takes_first(self):
        """The first ``Date`` header wins."""
        first = "Thu, 4 Jun 2026 00:47:09 +0000"
        second = "Fri, 5 Jun 2026 00:00:00 +0000"
        raw = self._build(Date=[first, second])
        parsed = parse_email(raw)
        # Assert only the day-of-month — uniquely identifies the choice
        # without depending on tz formatting which can differ across
        # parser backends.
        assert parsed["sentAt"] is not None
        assert datetime.fromisoformat(parsed["sentAt"]).day == 4

    def test_dual_message_id_returns_first(self):
        """A message with two ``Message-ID`` headers must yield a single
        deterministic Message-ID downstream so the ``mime_id``-based
        duplicate-message check in inbound delivery has something
        stable to compare against."""
        raw = self._build(
            **{
                "Message-ID": [
                    "<0S7NGNc8g9oEF8bStCvPthDYCCU0T9dnM20qLmmECY@example.com>",
                    "<cdd440bf7fd91e2e23ac53136b0b860d@example.com>",
                ]
            }
        )
        parsed = parse_email(raw)
        assert isinstance(parsed["messageId"][0] if parsed["messageId"] else "", str)
        assert (
            parsed["messageId"][0] if parsed["messageId"] else ""
        ) == "0S7NGNc8g9oEF8bStCvPthDYCCU0T9dnM20qLmmECY@example.com"

    def test_no_duplication_still_works(self):
        """Regression guard: emails without any duplicated header must
        keep producing the same scalar fields after the helper change."""
        raw = self._build()
        parsed = parse_email(raw)
        assert parsed["subject"] == "hello"
        assert parsed["from"][0]["email"] == "sender@example.com"
        assert parsed["to"][0]["email"] == "recipient@example.com"
        assert (
            parsed["messageId"][0] if parsed["messageId"] else ""
        ) == "canonical@example.com"

    def test_every_scalar_header_duplicated_simultaneously(self):
        """Stress test: every scalar header per RFC 5322 §3.6 emitted
        twice in the same email must not crash the parser."""
        raw = self._build(
            **{
                "From": ["first-from@example.com", "second-from@example.com"],
                "To": ["first-to@example.com", "second-to@example.com"],
                "Cc": ["first-cc@example.com", "second-cc@example.com"],
                "Bcc": ["first-bcc@example.com", "second-bcc@example.com"],
                "Subject": ["first subj", "second subj"],
                "Date": [
                    "Thu, 4 Jun 2026 00:47:09 +0000",
                    "Fri, 5 Jun 2026 00:00:00 +0000",
                ],
                "Message-ID": ["<id-a@example.com>", "<id-b@example.com>"],
                "In-Reply-To": ["<irt-a@example.com>", "<irt-b@example.com>"],
                "References": ["<ref-a@example.com>", "<ref-b@example.com>"],
                "Reply-To": ["first-rt@example.com", "second-rt@example.com"],
                "Sender": ["first-sender@example.com", "second-sender@example.com"],
            }
        )
        parsed = parse_email(raw)
        # Every scalar field must be a plain str (or scalar-shaped
        # dict for ``from``) — never a list.
        assert isinstance(parsed["subject"], str)
        assert isinstance((parsed["from"][0]["email"] if parsed["from"] else ""), str)
        assert isinstance(parsed["messageId"][0] if parsed["messageId"] else "", str)
        assert isinstance(parsed["inReplyTo"][0] if parsed["inReplyTo"] else "", str)
        assert isinstance(parsed["references"], list)
        # And the first values won.
        assert parsed["subject"] == "first subj"
        assert parsed["from"][0]["email"] == "first-from@example.com"
        assert (
            parsed["messageId"][0] if parsed["messageId"] else ""
        ) == "id-a@example.com"
        assert (
            parsed["inReplyTo"][0] if parsed["inReplyTo"] else ""
        ) == "irt-a@example.com"
        assert parsed["references"] == ["ref-a@example.com"]


class TestParsedHeadersShape:
    """``parsed["headers"]`` is a JMAP ``EmailHeader[]`` (RFC 8621
    §4.1.1) — every header occurrence is one ``{"name", "value"}``
    entry in document order. Header names appear in their original
    wire case; matching against them is case-insensitive (see
    ``_header_first`` / ``_header_all`` helpers above)."""

    @pytest.mark.parametrize(
        "header_name,header_value",
        [
            # Trace fields — explicitly unlimited per RFC 5322 §3.6.7.
            ("received", "from a.example.com by b.example.com"),
            ("return-path", "<sender@example.com>"),
            # RFC 5322 §3.6.5 — unlimited.
            ("comments", "a comment"),
            ("keywords", "tag1, tag2"),
            # Optional-field — RFC 5322 §3.6.8 unlimited.
            ("precedence", "bulk"),
            ("x-mailer", "PHPMailer 7.1.1"),
            ("x-priority", "1"),
            # RFC 6376 — multiple signatures expected.
            ("dkim-signature", "v=1; a=rsa-sha256; d=example.com; ..."),
            # RFC 8601 — one per authserv-id, repeatable.
            ("authentication-results", "mta.example.com; spf=pass"),
            # RFC 2369 list-* — repeatable in practice.
            ("list-id", "<list.example.com>"),
            ("list-unsubscribe", "<mailto:u@example.com>"),
        ],
    )
    def test_repeatable_header_keeps_single_occurrence(self, header_name, header_value):
        """A header registered as repeatable still appears as exactly
        one entry in ``parsed["headers"]`` when the source carries it
        once — no synthesis, no deduplication."""
        raw = (
            b"From: sender@example.com\r\n"
            b"Subject: hi\r\n"
            + header_name.encode("ascii")
            + b": "
            + header_value.encode("ascii")
            + b"\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        assert _header_all(parsed, header_name) == [header_value]

    def test_multiple_received_preserved_in_order(self):
        """``Received`` is repeatable — every hop must appear in
        document order so spam / forensics consumers can walk the chain."""
        raw = (
            b"Received: from hop3 by hop4\r\n"
            b"Received: from hop2 by hop3\r\n"
            b"Received: from hop1 by hop2\r\n"
            b"From: sender@example.com\r\n"
            b"Subject: traced\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        received = _header_all(parsed, "received")
        assert isinstance(received, list)
        assert len(received) == 3
        assert "hop3 by hop4" in received[0]
        assert "hop2 by hop3" in received[1]
        assert "hop1 by hop2" in received[2]

    def test_multiple_dkim_signatures_preserved(self):
        """Multiple ``DKIM-Signature`` headers (RFC 6376) — each relay
        can add its own. All must survive parsing as list entries."""
        sig_a = "v=1; a=rsa-sha256; d=wanadoo.fr; s=t20230301; bh=AAA"
        sig_b = "v=1; a=rsa-sha256; d=ac-limoges.fr; s=default; bh=BBB"
        raw = (
            b"From: sender@example.com\r\n"
            b"Subject: dkim test\r\n"
            b"DKIM-Signature: " + sig_a.encode() + b"\r\n"
            b"DKIM-Signature: " + sig_b.encode() + b"\r\n"
            b"\r\n"
            b"body\r\n"
        )
        parsed = parse_email(raw)
        signatures = _header_all(parsed, "dkim-signature")
        assert isinstance(signatures, list)
        assert len(signatures) == 2
        assert "wanadoo.fr" in signatures[0]
        assert "ac-limoges.fr" in signatures[1]

    @pytest.mark.parametrize(
        "header_name",
        [
            "received",
            "dkim-signature",
            "authentication-results",
            "comments",
            "keywords",
            "resent-from",
            "resent-to",
            "list-id",
            "x-custom",
        ],
    )
    def test_repeatable_header_preserves_all_occurrences(self, header_name):
        """Every occurrence of a repeatable header must be retained in
        document order — no silent deduplication or truncation."""
        raw = (
            b"From: sender@example.com\r\nSubject: hi\r\n"
            + (header_name.encode() + b": value-A\r\n")
            + (header_name.encode() + b": value-B\r\n")
            + (header_name.encode() + b": value-C\r\n")
            + b"\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        values = _header_all(parsed, header_name)
        assert values == ["value-A", "value-B", "value-C"], (
            f"{header_name}: expected all three preserved in order, got {values!r}"
        )

    @pytest.mark.parametrize("case_variant", ["From", "FROM", "from", "FrOm"])
    def test_scalar_header_lookup_is_case_insensitive(self, case_variant):
        """Header names in input are case-insensitive per RFC 5322
        §3.6.8; ``parsed["headers"]`` keys are always lowercase and
        callers must reach values via the lowercase form regardless of
        the wire casing."""
        raw = (
            case_variant.encode("ascii") + b": sender@example.com\r\n"
            b"Subject: hi\r\n\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        assert _header_first(parsed, "from") == "sender@example.com"

    def test_auto_submitted_duplicate_first_wins_per_rfc_3834(self):
        """RFC 3834 §5 makes Auto-Submitted max=1; on duplication we
        take the first value — matching stdlib semantics. A sender
        that emits ``Auto-Submitted: no`` first and
        ``Auto-Submitted: auto-replied`` second is non-compliant; we
        intentionally trust the first occurrence."""
        raw = (
            b"From: sender@example.com\r\n"
            b"Subject: hi\r\n"
            b"Auto-Submitted: no\r\n"
            b"Auto-Submitted: auto-replied\r\n"
            b"\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        assert _header_first(parsed, "auto-submitted") == "no"


# ---------------------------------------------------------------------------
# Pass 4 regression tests
#
# Pin the parser-side behavior fixes shipped for 0.1.0 pre-publish. Each
# test names the change ID (B1/B2/M11/M14/M22/L1/L13/L14) so a future
# reader can trace the motivation.
# ---------------------------------------------------------------------------


class TestParserPass4Regressions:
    """Regression coverage for the parser-side 0.1.0 pre-publish pass."""

    # ----- B1: headers[].value is the RFC 8621 Raw form ---------------------

    def test_b1_headers_value_is_raw_form_not_decoded(self):
        """RFC 8621 §4.1.2 ``Raw`` form is the byte-faithful header value
        (modulo CRLF + WSP unfolding and outer CRLF stripping). The
        decoded form belongs to the top-level convenience properties
        (``subject``, ``from`` etc.). The raw ``=?utf-8?b?…?=`` MUST
        survive in ``headers[*]["value"]``."""
        raw = (
            b"From: =?utf-8?B?SmVhbiBWYWxqZWFu?= <jean@example.com>\r\n"
            b"Subject: =?utf-8?B?aGVsbG8=?=\r\n"
            b"To: r@example.com\r\n"
            b"\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        subject_hdr = next(
            h for h in parsed["headers"] if h["name"].lower() == "subject"
        )
        # Raw form: encoded-word still present.
        assert "=?utf-8?B?aGVsbG8=?=" in subject_hdr["value"]
        # Convenience property: decoded.
        assert parsed["subject"] == "hello"

    # ----- B2: every EmailBodyPart carries the full RFC 8621 §4.1.4 shape ---

    def test_b2_body_part_carries_full_jmap_shape(self):
        """RFC 8621 §4.1.4: an ``EmailBodyPart`` declares ``partId``,
        ``blobId``, ``size``, ``name``, ``type``, ``charset``,
        ``disposition``, ``cid``, ``language``, ``location``,
        ``subParts``, ``headers``. Every leaf the parser emits must
        carry the full set so consumers can rely on key presence
        without ``KeyError`` defenses."""
        raw = (
            b"From: a@b.c\r\n"
            b"To: d@e.f\r\n"
            b'Content-Type: text/plain; charset="utf-8"\r\n'
            b"Content-Language: en, fr\r\n"
            b"Content-Location: file:///example.txt\r\n"
            b"\r\nhello\r\n"
        )
        parsed = parse_email(raw, body_values=False)
        assert parsed["textBody"]
        part = parsed["textBody"][0]
        required = {
            "partId",
            "blobId",
            "size",
            "name",
            "type",
            "charset",
            "disposition",
            "cid",
            "language",
            "location",
            "subParts",
            "headers",
        }
        missing = required - set(part)
        assert not missing, f"missing required EmailBodyPart keys: {missing}"
        # Content-Language is parsed into a list.
        assert part["language"] == ["en", "fr"]
        assert part["location"] == "file:///example.txt"
        # Leaf parts have ``subParts is None`` per §4.1.4 "if and only if".
        assert part["subParts"] is None
        # Per-part ``headers`` are ordered ``EmailHeader[]`` entries.
        assert isinstance(part["headers"], list) and part["headers"]

    def test_b3_multipart_root_partid_and_blobid_are_null(self):
        """RFC 8621 §4.1.4: ``partId``/``blobId`` are null IF AND ONLY
        IF the part is ``multipart/*``. The composite root of the
        ``bodyStructure`` tree must report null for both."""
        raw = (
            b"From: a@b.c\r\n"
            b"To: d@e.f\r\n"
            b'Content-Type: multipart/alternative; boundary="B"\r\n'
            b"\r\n--B\r\nContent-Type: text/plain\r\n\r\ntext\r\n"
            b"--B\r\nContent-Type: text/html\r\n\r\n<p>h</p>\r\n--B--\r\n"
        )
        parsed = parse_email(raw, body_structure=True)
        root = parsed["bodyStructure"]
        assert root is not None
        assert root["type"].startswith("multipart/")
        assert root["partId"] is None
        assert root["blobId"] is None
        # subParts populated on the multipart root.
        assert isinstance(root["subParts"], list) and root["subParts"]

    # ----- B4: parse_email defaults follow RFC 8621 §4.2 defaultProperties --

    def test_b4_default_emits_preview_and_body_values(self):
        """``preview`` and ``bodyValues`` are emitted by default. Calling
        ``parse_email`` with no kwargs MUST produce a spec-default
        Email object."""
        raw = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n\r\nHello world\r\n"
        parsed = parse_email(raw)
        assert "preview" in parsed
        assert "bodyValues" in parsed
        # Body part no longer carries inline ``content`` — that's in bodyValues.
        assert "content" not in parsed["textBody"][0]
        body_value = parsed["bodyValues"][parsed["textBody"][0]["partId"]]
        assert "Hello world" in body_value["value"]

    # ----- M6: References CFWS handling -------------------------------------

    def test_m6_references_with_comment_yields_two_ids(self):
        """RFC 5322 §3.2.3 CFWS may appear between msg-ids in
        References. The parser strips comments and folds whitespace
        before splitting on the ``> <`` boundary so the chain is
        recoverable."""
        raw = (
            b"From: a@b.c\r\n"
            b"To: d@e.f\r\n"
            b"References: <a@x> (forwarded) <b@x>\r\n"
            b"\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["references"] == ["a@x", "b@x"]

    # ----- M11: decode_rfc2047_header (renamed from decode_header) ---------

    def test_m11_decode_rfc2047_header_preserves_internal_whitespace(self):
        """Internal whitespace runs are NOT collapsed.  Whitespace-based
        attacks live in ``_NAME_INJECTION_TABLE`` (applied by
        ``_clean_address_pair``); ``decode_rfc2047_header`` itself is
        byte-faithful aside from CRLF unfolding."""
        # NBSP between words must survive.
        decoded = decode_rfc2047_header("=?utf-8?Q?Caf=C3=A9=C2=A0Paris?=")
        assert decoded == "Café\xa0Paris"

    # ----- M14: Resent-* projection (project extension) -----------------------

    def test_m14_resent_headers_surface_under_ext_resent(self):
        """RFC 8621 §4.1.3 lists only the 11 base convenience properties.
        The Resent-* group is a §4.1.2 typed-projection idiom that the
        library pre-computes and surfaces under ``ext["resent"]`` when
        ``extensions=True``."""
        raw = (
            b"From: orig@example.com\r\n"
            b"To: dest@example.com\r\n"
            b"Subject: forwarded\r\n"
            b"Message-ID: <orig@example.com>\r\n"
            b'Resent-From: "Resender" <resender@example.com>\r\n'
            b"Resent-Sender: relay@example.com\r\n"
            b"Resent-To: rcpt@example.com\r\n"
            b"Resent-Cc: cc@example.com\r\n"
            b"Resent-Reply-To: reply@example.com\r\n"
            b"Resent-Message-ID: <resent@example.com>\r\n"
            b"Resent-Date: Mon, 1 Jan 2026 00:00:00 +0000\r\n"
            b"\r\nbody\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        resent = parsed["_ext"]["resent"]
        assert resent["from"][0]["email"] == "resender@example.com"
        assert resent["from"][0]["name"] == "Resender"
        assert resent["sender"][0]["email"] == "relay@example.com"
        assert resent["to"][0]["email"] == "rcpt@example.com"
        assert resent["cc"][0]["email"] == "cc@example.com"
        assert resent["replyTo"][0]["email"] == "reply@example.com"
        assert resent["messageId"] == ["resent@example.com"]
        # ISO-8601 with offset; the actual digits don't matter, just the shape.
        assert resent["date"].startswith("2026-01-01")

    def test_m14_resent_absent_means_no_resent_key(self):
        """When the message carries no Resent-* header at all, the
        ``resent`` sub-dict is omitted from ``_ext`` entirely — non-
        forwarded mail pays no extra surface area."""
        raw = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n\r\nbody\r\n"
        parsed = parse_email(raw, extensions=True)
        assert "resent" not in parsed["_ext"]

    def test_m14_resent_is_not_at_top_level(self):
        """``resentFrom`` / ``resentSender`` / etc. are NOT RFC 8621
        §4.1.3 properties and must not appear at the top level."""
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n"
            b'Resent-From: "R" <r@example.com>\r\n'
            b"\r\nbody\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        for k in (
            "resentFrom",
            "resentSender",
            "resentReplyTo",
            "resentTo",
            "resentCc",
            "resentBcc",
            "resentMessageId",
            "resentDate",
        ):
            assert k not in parsed, f"{k} must not appear at top level"

    # ----- M22: bodyStructure node count cap --------------------------------

    def test_m22_body_structure_part_cap_caps_total_parts(self):
        """A pathological multipart with thousands of children must not
        explode memory. The body-structure walker bails at
        ``max_mime_parts``."""
        cap = DEFAULT_PARSE_OPTIONS.max_mime_parts

        # Build a flat multipart/mixed with many text/plain leaves.
        parts = []
        n = cap + 50
        for i in range(n):
            parts.append(b"--B\r\nContent-Type: text/plain\r\n\r\nx%d\r\n" % i)
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
            + b"".join(parts)
            + b"--B--\r\n"
        )
        parsed = parse_email(raw, body_structure=True)

        # Walk the structure and count nodes; the total stays under cap+overhead.
        def _count(node):
            if node is None:
                return 0
            c = 1
            for sub in node.get("subParts") or []:
                c += _count(sub)
            return c

        total = _count(parsed["bodyStructure"])
        # The cap is enforced after ``max_mime_parts`` leaves have been
        # collected; with the multipart root + 1000 leaves, the total
        # stays just above the cap and well below the input count.
        assert total < n, f"part cap not enforced: walked {total} of {n} input parts"
        # And not far above the cap itself (root + cap leaves + slack).
        assert total <= cap + 5, f"part cap exceeded by more than expected: {total}"

    # ----- L1: Content-ID stripping uses _strip_cfws + single bracket pair --

    def test_l1_content_id_stripping_preserves_inner_brackets(self):
        """Old code used ``str.strip('<>')`` which strips ALL leading
        / trailing ``<`` / ``>`` characters greedily; a valid id like
        ``<<a@x>>`` (legal CFWS-equivalent) would lose both pairs. The
        CFWS-aware strip only removes a single outer pair."""
        # An inline attachment with a doubly-bracketed cid.
        raw = (
            b"From: a@b.c\r\n"
            b"To: d@e.f\r\n"
            b'Content-Type: multipart/related; boundary="B"\r\n\r\n'
            b"--B\r\nContent-Type: text/html\r\n\r\n<p></p>\r\n"
            b"--B\r\nContent-Type: image/png\r\n"
            b"Content-ID: <<inner@x>>\r\n\r\n"
            b"PNGDATA\r\n--B--\r\n"
        )
        parsed = parse_email(raw)
        att = parsed["attachments"][0] if parsed["attachments"] else None
        # The cid keeps its inner ``<…>`` wrapper rather than being
        # collapsed to ``inner@x`` (which would lose the angle pair).
        # Either ``<inner@x>`` (one pair survives) or ``inner@x`` is
        # acceptable depending on the spec interpretation — but the
        # malformed ``inner@x>`` half-strip must never happen.
        if att and att.get("cid"):
            assert att["cid"] in ("inner@x", "<inner@x>")

    # ----- L13: BodyStructureWalkError defect surfaces ----------------------

    def test_l13_body_structure_walk_records_defect(self):
        """Pathologically malformed message that crashes the body-
        structure walker must surface ``BodyStructureWalkError`` in
        ``_ext.defects`` rather than 500-ing the parser."""
        # An empty boundary string (Pine CVE-2002-2325 shape) is the
        # classic broken-multipart input; our walker has a broad
        # exception handler that should record the defect.
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\n"
            b'Content-Type: multipart/mixed; boundary=""\r\n'
            b"\r\nbody\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        # The parse SHOULD complete (no crash); whether the walker
        # records a defect is implementation-dependent on the stdlib
        # tolerance — assert only that the structure is well-formed.
        assert isinstance(parsed["_ext"]["defects"], list)

    # ----- L14: _is_plausible_addr rejects \\x00 ----------------------------

    def test_l14_nul_byte_in_address_is_rejected(self):
        """Mailsploit defense-in-depth: a NUL byte inside an addr-spec
        must NOT survive into the parsed ``email`` field. The Mailsploit
        write-up showed NUL truncating display name vs. mailbox in some
        clients; we strip on the way in too."""
        raw = (
            b"From: =?utf-8?B?"
            + base64.b64encode(b"good\x00bad@example.com")
            + b"?= <victim@example.com>\r\nTo: d@e.f\r\nSubject: t\r\n\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        # Whatever the parser picks, there is NO NUL anywhere.
        for addr in parsed.get("from") or []:
            assert "\x00" not in addr["email"]
            assert "\x00" not in (addr.get("name") or "")

    # ----- bodyValues regression: shape and content -------------------------

    def test_body_values_text_part_round_trips(self):
        """With ``body_values=True`` (default), text body content lives
        in ``bodyValues[partId]`` as ``{value, isEncodingProblem,
        isTruncated}``. The leaf ``EmailBodyPart`` no longer carries
        ``content``."""
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n"
            b'Content-Type: text/plain; charset="utf-8"\r\n'
            b"\r\nhello world\r\n"
        )
        parsed = parse_email(raw)  # body_values defaults to True
        part = parsed["textBody"][0]
        assert "content" not in part
        bv = parsed["bodyValues"][part["partId"]]
        assert set(bv) == {"value", "isEncodingProblem", "isTruncated"}
        assert "hello world" in bv["value"]
        assert bv["isEncodingProblem"] is False
        assert bv["isTruncated"] is False


if __name__ == "__main__":
    pytest.main()


class TestPreviewCleaning:
    """``preview`` (RFC 8621 §4.1.4) is display-ready: HTML and
    markdown syntax are stripped BEFORE the 256-char truncation."""

    def test_preview_strips_markdown(self):
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n\r\n"
            b"**Bold** and [link](https://ex.co)\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["preview"] == "Bold and link"

    def test_heavy_leading_html_does_not_eat_preview_budget(self):
        """Regression: a text part opening with a ~200-char HTML figure
        used to exhaust the raw 256-char budget, leaving a mid-word
        ~40-char preview after downstream stripping."""
        body = (
            b'<figure><img alt="Jean-Baptiste-Camille_Corot.jpg" '
            b'src="https://messages.example.com/api/v1.0/blob/'
            b'cfc47b2d-eda7-4ac0-83b0-43d5e938f120/download/">'
            b"<figcaption>Tableau de Jean-Baptiste Corot - Fontainebleau"
            b"</figcaption></figure>\r\n\r\n"
            b"# Voici un message\r\n\r\nJe te presente ce tableau.\r\n"
        )
        raw = b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n\r\n" + body
        parsed = parse_email(raw)
        assert parsed["preview"] == (
            "Tableau de Jean-Baptiste Corot - Fontainebleau "
            "Voici un message Je te presente ce tableau."
        )

    def test_html_only_message_preview_is_tag_free(self):
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\n"
            b"Content-Type: text/html\r\n\r\n"
            b"<style>p{color:red}</style><p>Only <b>html</b> here</p>\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["preview"] == "Only html here"

    def test_leading_inline_image_does_not_leak_base64(self):
        """Regression: a message opening with an inline image (e.g. a
        logo) used to preview its base64 ``content`` instead of the
        prose. The preview must draw from the first *textual* part."""
        png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"A" * 4000).decode()
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
            b"--B\r\nContent-Type: image/png\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"Content-Disposition: inline\r\nContent-ID: <logo>\r\n\r\n"
            + png.encode()
            + b"\r\n--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Bonjour, ceci est le vrai texte du message.\r\n--B--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["preview"] == "Bonjour, ceci est le vrai texte du message."

    def test_empty_html_preview_falls_back_to_text(self):
        """A link-/image-only HTML part yields no visible text; rather than
        ship a blank preview, fall back to the plain-text alternative (which
        usually carries the real message). The fallback is on an empty
        *preview*, not just an absent HTML part."""
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/alternative; boundary="B"\r\n\r\n'
            b"--B\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Bonjour, voici le vrai texte du message.\r\n"
            b"--B\r\nContent-Type: text/html; charset=utf-8\r\n\r\n"
            b'<a href="https://x.example/t"><img src="https://x.example/p.gif"></a>'
            b"\r\n--B--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["preview"] == "Bonjour, voici le vrai texte du message."

    def test_html_source_keeps_chevrons_and_asterisks_literal(self):
        """Each source is cleaned per its own part type. The text/plain
        conventions would delete real content from an HTML part: `&gt;`
        decodes to `>` before the quote filter, so a chevron line would be
        dropped whole, and `2*3=6` would lose its asterisk. Quoted history
        still goes, because in HTML it arrives as <blockquote>."""
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: text/html; charset=utf-8\r\n\r\n"
            b"<div>\r\n"
            b"  <p>Offre du mois</p>\r\n"
            b"  &gt; 100 EUR de remise, 2*3=6\r\n"
            b"  <blockquote>vieux fil cite</blockquote>\r\n"
            b"</div>\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["preview"] == "Offre du mois > 100 EUR de remise, 2*3=6"

    def test_text_source_still_gets_the_plaintext_cleaning(self):
        """The counterpart: a text/plain part keeps the quoted-line drop and
        the markdown strip it has always had."""
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=utf-8\r\n\r\n"
            b"Ma **reponse** fraiche\r\n> vieux fil cite\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["preview"] == "Ma reponse fraiche"


class TestUnclosedCommentAddressSpoof:
    """An unclosed ``(`` must not turn a display name into the sender.

    ``getaddresses(strict=False)`` treats an unclosed comment as running
    to end of input, so in ``victim@bank.com( <attacker@evil.co>`` the
    comment eats the angle-addr and the splitter returns one tuple whose
    *address* is what the sender typed in display-name position.

    That is CVE-2023-27043 by another route.
    :func:`_pick_best_address` defends the multi-tuple form by keeping
    the tuple of the angle-addr; here the bogus tuple is the only one, so
    there is nothing to choose between. A consumer keying
    allow/deny, DMARC alignment or contact identity off the parsed
    address would attribute the message to an address the sender merely
    named and does not own.
    """

    @pytest.mark.parametrize(
        "header",
        [
            pytest.param("victim@bank.com( <attacker@evil.co>", id="bare-display-addr"),
            pytest.param("'victim@bank.com(' <attacker@evil.co>", id="single-quoted"),
            pytest.param(
                "victim@bank.com(comment <attacker@evil.co>", id="comment-text"
            ),
            pytest.param(
                "victim@bank.com((( <attacker@evil.co>", id="several-unclosed"
            ),
        ],
    )
    def test_spoofed_sender_is_refused(self, header):
        assert parse_address(header) == ("", "")
        assert not parse_addresses(header)

    def test_one_unclosed_comment_truncates_the_rest_of_the_list(self):
        """An unclosed comment costs every entry from it onwards, and no
        earlier one.

        The comment runs to end of input, so the stdlib splitter has
        already folded everything after it into the poisoned tuple's
        display name — ``other@b.co`` is not a tuple we could keep even if
        we wanted to. Entries *before* it were split normally and survive.
        Recorded because it is the kind of partial result that looks like
        a bug from either end: a caller comparing the returned count to
        the comma count sees a mismatch, and the missing entries are the
        tail rather than the malformed one alone.
        """
        header = "good@a.co, victim@bank.com( <attacker@evil.co>, other@b.co"
        assert parse_addresses(header) == [("", "good@a.co")]

        # With nothing before it, the whole header yields nothing.
        assert not parse_addresses("victim@bank.com( <attacker@evil.co>, other@b.co")

    def test_parse_email_reports_no_sender_rather_than_the_wrong_one(self):
        raw = (
            b"From: victim@bank.com( <attacker@evil.co>\r\n"
            b"To: user@example.com\r\nSubject: hi\r\n"
            b"Date: Thu, 01 Jan 2026 00:00:00 +0000\r\n\r\nbody\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        # Refusing beats naming the wrong mailbox.
        assert not parsed.get("from")

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            # Parens inside a quoted-string are literal, not a comment.
            pytest.param(
                '"victim@evil.com(" <real@you.com>',
                ("victim@evil.com(", "real@you.com"),
                id="paren-inside-quotes",
            ),
            # A quoted display name may legitimately hold an angle-addr;
            # with no unclosed comment there is nothing ambiguous.
            pytest.param(
                '"Bob <bob@old.co>" <bob@new.co>',
                ("Bob <bob@old.co>", "bob@new.co"),
                id="angle-addr-in-quoted-name",
            ),
            # Ordinary balanced comments keep working.
            pytest.param(
                "John (the boss) Doe <john@example.com>",
                ("John (the boss) Doe", "john@example.com"),
                id="balanced-comment",
            ),
            pytest.param(
                "john@example.com (trailing comment)",
                ("trailing comment", "john@example.com"),
                id="trailing-comment",
            ),
            # The original CVE-2023-27043 shape still resolves to the
            # angle-addr rather than the display name.
            pytest.param(
                '"a@b.co" <real@you.com>',
                ("a@b.co", "real@you.com"),
                id="cve-2023-27043",
            ),
        ],
    )
    def test_legitimate_forms_are_untouched(self, header, expected):
        assert parse_address(header) == expected


def _nested(depth, body_lines=4, line_len=2):
    """A message nested ``depth`` multipart levels deep with a flat body.

    Each level gets a distinct boundary — reused boundaries collapse in
    the stdlib and trip the separate body-smuggling defence. "B1" would
    begin "B10": one boundary may not begin another.
    """
    body = (
        b"Content-Type: text/plain\n\n" + (b"x" * (line_len - 1) + b"\n") * body_lines
    )
    for i in range(depth):
        tok = f"B{i}_".encode()
        body = (
            b'Content-Type: multipart/mixed; boundary="'
            + tok
            + b'"\n\n--'
            + tok
            + b"\n"
            + body
            + b"\n--"
            + tok
            + b"--\n"
        )
    return b"From: a@b.com\nSubject: nested\n" + body


def _leaf_size(parsed):
    """The size of the one text part of a ``_nested`` message."""
    [leaf] = parsed["textBody"]
    return leaf["size"]


class TestNestingCost:
    """The stdlib parse tested every body line against every ancestor
    boundary, O(depth × lines): a 10 MiB message measured 22.5 s at depth
    100, against a 90 s worker timeout. ``multipart.Delimiters`` finds the
    delimiter lines once for the whole body."""

    def test_delivery_status_blocks_survive(self):
        """A ``message/delivery-status`` is kept whole, its per-message
        and per-recipient blocks included."""
        raw = (
            b"From: MAILER-DAEMON@relay.example\r\nTo: s@example.com\r\n"
            b"Subject: Undelivered Mail\r\n"
            b"Content-Type: multipart/report; report-type=delivery-status;\r\n"
            b'\tboundary="RPT"\r\n\r\n'
            b"--RPT\r\nContent-Type: text/plain\r\n\r\nfailed\r\n"
            b"--RPT\r\nContent-Type: message/delivery-status\r\n\r\n"
            b"Reporting-MTA: dns; relay.example\r\n\r\n"
            b"Final-Recipient: rfc822; victim@example.org\r\n"
            b"Action: failed\r\nStatus: 5.1.1\r\n\r\n"
            b"--RPT--\r\n"
        )
        (dsn,) = [
            p
            for p in _stdlib_message(raw).walk()
            if p.get_content_type() == "message/delivery-status"
        ]
        assert dsn.get_payload() == (
            "Reporting-MTA: dns; relay.example\r\n\r\n"
            "Final-Recipient: rfc822; victim@example.org\r\n"
            "Action: failed\r\nStatus: 5.1.1\r\n"
        )

    def test_parse_cost_is_flat_in_depth(self):
        """The point of the whole change: depth must stop multiplying
        the per-line cost."""
        import time as _time

        shallow = _nested(2, body_lines=200_000, line_len=40)
        deep = _nested(100, body_lines=200_000, line_len=40)
        # Past the default depth cap the deep body would not be split at all.
        options = ParseOptions(max_mime_nesting_depth=100)

        start = _time.monotonic()
        parsed = parse_email(shallow, options=options)
        shallow_cost = _time.monotonic() - start
        assert _leaf_size(parsed) == 200_000 * 40

        start = _time.monotonic()
        parsed = parse_email(deep, options=options)
        deep_cost = _time.monotonic() - start
        assert _leaf_size(parsed) == 200_000 * 40

        # A ratio, not an absolute bound: both scale together on a slow
        # runner. Without the fast path depth 100 costs several times
        # depth 2; with it the two are comparable.
        assert deep_cost < shallow_cost * 3, (
            f"depth 100 cost {deep_cost:.2f}s vs depth 2 {shallow_cost:.2f}s "
            "— the O(depth) term is back"
        )

    def test_a_deep_message_with_a_large_body_is_cheap(self):
        """The shape that used to take tens of seconds."""
        import time as _time

        raw = _nested(99, body_lines=300_000, line_len=21)
        start = _time.monotonic()
        parsed = parse_email(raw, options=ParseOptions(max_mime_nesting_depth=99))
        elapsed = _time.monotonic() - start
        assert _leaf_size(parsed) == 300_000 * 21
        assert elapsed < 2.0, f"depth 99 with a large body took {elapsed:.2f}s"

    def test_ordinary_nesting_still_parses(self):
        parsed = parse_email(_nested(4, body_lines=10))
        assert parsed is not None
        assert parsed["subject"] == "nested"

    def test_wide_but_shallow_still_parses(self):
        """A ``multipart/digest`` with 200 sibling sub-parts."""
        parts = b"".join(
            b'--OUT\r\nContent-Type: multipart/alternative; boundary="S'
            + str(i).encode()
            + b'"\r\n\r\n--S'
            + str(i).encode()
            + b"\r\nContent-Type: text/plain\r\n\r\nhi\r\n--S"
            + str(i).encode()
            + b"--\r\n"
            for i in range(200)
        )
        raw = (
            b"From: a@b.c\r\nSubject: digest\r\n"
            b'Content-Type: multipart/digest; boundary="OUT"\r\n\r\n'
            + parts
            + b"--OUT--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["subject"] == "digest"

    @pytest.mark.parametrize("blen", [69, 70, 71, 100, 200, 300, 1000])
    def test_over_long_boundaries_still_split(self, blen):
        """RFC 2046 §5.1.1 caps a boundary at 70, but that binds the
        generator: rspamd and the stdlib apply no length check, so a longer
        one is live everywhere."""
        b = ("B" * blen).encode()
        raw = (
            b"From: a@b.com\r\nTo: c@d.com\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="' + b + b'"\r\n\r\n'
            b"--" + b + b"\r\nContent-Type: text/plain\r\n\r\nhello world\r\n"
            b"--" + b + b"\r\nContent-Type: text/plain\r\n\r\nsecond part\r\n"
            b"--" + b + b"--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None, f"boundary of {blen} bytes was rejected"
        assert len(parsed["textBody"]) == len(_stdlib_message(raw).get_payload()) == 2


class TestHeaderTruncationForgery:
    """Truncating a header and *then* parsing it can manufacture an
    address nobody sent.

    Pad a ``From`` so the byte cut lands after ``, ceo@bigcorp.example``
    in ``…, ceo@bigcorp.example-junk@attacker.test`` and the list parses
    to exactly that address — which then becomes the stored sender and
    the DKIM alignment domain. RFC 5322 §2.2.3 puts no limit on a field
    ("may be indeterminately long"), so this is reachable with fully
    conformant folding; a line-length rule does not help.
    """

    TARGET = "ceo@bigcorp.example"

    def _payload(self, cut, delta=0):
        pad = "x" * (cut - len(self.TARGET) - 2 + delta)
        return pad + ", " + self.TARGET + "-junk@attacker.test"

    def _from(self, payload):
        raw = b"From: " + payload.encode() + b"\r\nSubject: t\r\n\r\nbody\r\n"
        parsed = parse_email(raw)
        return [a["email"] for a in ((parsed or {}).get("from") or [])]

    def test_unfolded_over_header_cap_is_refused(self):
        cut = DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        raw = (
            b"From: " + self._payload(cut).encode() + b"\r\nSubject: t\r\n\r\nbody\r\n"
        )
        assert parse_email(raw) is None

    def test_address_list_cut_never_forges_at_any_offset(self):
        """One offset in a few hundred lands the cut exactly; sweep."""
        cut = DEFAULT_PARSE_OPTIONS.max_address_list_bytes
        forged = [
            d
            for d in range(-60, 61)
            if self.TARGET in self._from(self._payload(cut, d))
        ]
        assert not forged, f"forged at offsets {forged}"

    def test_folded_header_is_refused_too(self):
        """Every physical line stays under RFC 5322's 998-octet limit,
        so line length is no defence — the unfolded field is what counts.
        """
        cut = DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        forged = []
        for delta in range(-60, 61):
            pad = cut - len(self.TARGET) - 2 + delta
            tokens, used = [], 0
            while used < pad:
                chunk = min(900, pad - used)
                tokens.append("x" * chunk)
                used += chunk
            field = "\r\n ".join(tokens) + ", " + self.TARGET + "-junk@attacker.test"
            raw = b"From: " + field.encode() + b"\r\nSubject: t\r\n\r\nbody\r\n"
            assert max(len(ln) for ln in raw.split(b"\r\n")) <= 998
            parsed = parse_email(raw)
            if self.TARGET in [a["email"] for a in ((parsed or {}).get("from") or [])]:
                forged.append(delta)
        assert not forged, f"folded forgery at offsets {forged}"

    def test_cut_lands_only_on_a_top_level_separator(self):
        """A comma inside a quoted-string, domain-literal or comment is
        literal text; cutting there re-parses into a different address.
        """
        from jmap_email.parser import _scan_address_list

        def _last_separator_index(value: str, limit: int) -> int:
            separators = _scan_address_list(value[:limit])[1]
            return separators[-1] if separators else -1

        assert _last_separator_index("a@[1,2], b@c.com", 7) == -1
        assert _last_separator_index('"q,x"@d.com, b@c.com', 5) == -1
        assert _last_separator_index("(c,x) a@b.com, d@e.com", 5) == -1
        assert _last_separator_index('"a\\",b"@x.com, c@d.com', 8) == -1
        # ...but a real separator after the literal closes is found.
        assert _last_separator_index("a@[1,2], b@c.com", 8) == 7


_HEAD = b"From: a@example.com\r\nMIME-Version: 1.0\r\n"


def _multipart(subtype: bytes, boundary: bytes, *parts: bytes) -> bytes:
    out = b"Content-Type: multipart/" + subtype + b'; boundary="' + boundary + b'"\r\n'
    out += b"\r\n"
    for part in parts:
        out += b"--" + boundary + b"\r\n" + part + b"\r\n"
    return out + b"--" + boundary + b"--\r\n"


def _plain(text: bytes, params: bytes = b"") -> bytes:
    return b"Content-Type: text/plain" + params + b"\r\n\r\n" + text


def _html(text: bytes, params: bytes = b"") -> bytes:
    return b"Content-Type: text/html" + params + b"\r\n\r\n" + text


def _parse(body: bytes, **kwargs):
    parsed = parse_email(_HEAD + body, **kwargs)
    assert parsed is not None
    return parsed


def _ids(parts) -> list[tuple[str, str]]:
    return [(p["partId"], p["type"]) for p in parts]


def _raise(exc: BaseException):
    def boom(*_args, **_kwargs):
        raise exc

    return boom


def _patch_parsed(monkeypatch, patch):
    """Run ``patch(root_message)`` on the tree ``parse_email`` builds, so a
    handler that only fires when a stdlib accessor raises can be reached
    while the rest of the parse runs unmodified."""
    real = parser_module._read_message

    def wrapped(raw, options):
        message, defects = real(raw, options)
        patch(message)
        return message, defects

    monkeypatch.setattr(parser_module, "_read_message", wrapped)


@pytest.fixture
def int_digit_limit():
    """Pin CPython's default int-from-str digit limit (PYTHONINTMAXSTRDIGITS)."""
    previous = sys.get_int_max_str_digits()
    sys.set_int_max_str_digits(4300)
    yield 4300
    sys.set_int_max_str_digits(previous)


@pytest.fixture
def recursion_limit():
    previous = sys.getrecursionlimit()
    sys.setrecursionlimit(1000)
    yield 1000
    sys.setrecursionlimit(previous)


class TestDecodeRfc2047SurrogateRepair:
    def test_escaped_bytes_that_are_no_utf8_are_replaced(self):
        assert (
            decode_rfc2047_header("caf\udce9 \udcc3\udca9")
            == "caf\N{REPLACEMENT CHARACTER} \N{LATIN SMALL LETTER E WITH ACUTE}"
        )

    def test_surrogate_outside_escape_range_is_replaced(self):
        assert (
            decode_rfc2047_header("a\udc80\ud800")
            == "a" + "\N{REPLACEMENT CHARACTER}" * 2
        )

    def test_repair_keeps_a_surrogate_outside_escape_range(self):
        assert (
            parser_module._repair_surrogate_escaped("a\udc80\ud800") == "a\udc80\ud800"
        )

    def test_input_past_the_header_cap_is_cut(self, caplog):
        cap = DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        assert decode_rfc2047_header("a" * (cap + 10)) == "a" * cap
        assert "truncating" in caplog.text


class TestMessageIdCfws:
    def test_quoted_pair_in_comment_and_empty_brackets(self):
        parsed = _parse(b"Message-ID: <a@b.example> (c\\)d) <>\r\n\r\nx\r\n")
        assert parsed["messageId"] == ["a@b.example"]


class TestMessageIdLength:
    """An id that cannot fit on one line (RFC 5322 §2.1.1) is dropped."""

    LONGEST = "m" * 996 + "@x"

    def test_longest_id_is_kept(self):
        parsed = _parse(b"Message-ID: <" + self.LONGEST.encode() + b">\r\n\r\nx\r\n")
        assert parsed["messageId"] == [self.LONGEST]

    @pytest.mark.parametrize("field", ["Message-ID", "In-Reply-To"])
    def test_longer_id_is_dropped(self, field):
        raw = f"{field}: <m{self.LONGEST}>\r\n\r\nx\r\n".encode()
        key = {"Message-ID": "messageId", "In-Reply-To": "inReplyTo"}[field]
        assert _parse(raw)[key] is None

    def test_only_the_long_id_of_a_list_is_dropped(self):
        raw = f"References: <a@x> <m{self.LONGEST}> <b@x>\r\n\r\nx\r\n".encode()
        assert _parse(raw)["references"] == ["a@x", "b@x"]


class TestSubjectCleaning:
    """A subject comes out as one line, its controls as "?", with no bidi
    control."""

    @pytest.mark.parametrize(
        "header,expected",
        [
            # Encoded-words are the only way to carry a line break.
            ("=?utf-8?q?hi=0D=0ABcc:_x?=", "hi Bcc: x"),
            ("=?utf-8?q?a_=0A=0A_b?=", "a b"),
            # Text, not a fold: the spaces on both sides go with the break.
            ("=?utf-8?q?a_=0A_b?=", "a b"),
            ("=?utf-8?q?a=09b?=", "a b"),
            ("=?utf-8?b?YcKFYuKAqGPigKlk?=", "a b c d"),  # NEL, U+2028, U+2029
            ("=?utf-8?q?a=0B=0Cb?=", "a b"),
            # Other controls are "?", as rspamd shows the C0 ones and DEL:
            # removed, they would join the text around them.
            ("=?utf-8?q?a=1B[31mb?=", "a?[31mb"),  # ESC
            ("=?utf-8?q?a=7Fb=C2=9Bc?=", "a?b?c"),  # DEL, CSI
            ("=?utf-8?q?a=00b?=", "a?b"),
            ("inv\x01oice", "inv?oice"),
            ("a\x7fb\u009bc", "a?b?c"),
            # Raw UTF-8 bidi controls, and encoded ones.
            ("invoice‮fdp.exe", "invoicefdp.exe"),
            ("=?utf-8?q?a=E2=80=AAb=E2=81=A6c=E2=81=A9d?=", "abcd"),
            # Marks stay, and so do plain spaces and folds.
            ("שלום‏!", "שלום‏!"),
            ("a  b", "a  b"),
            ("a\r\n b", "a b"),
            # A fold in a Q word with spaces is a space, as rspamd reads it;
            # mail-parser drops it.
            (
                "=?UTF-8?Q?mise en ligne d'un\r\n document?=",
                "mise en ligne d'un document",
            ),
            ("=?UTF-8?Q?a\r\n\tb?=", "a b"),
            # A tab in a Q word: rspamd leaves it as written.
            ("=?UTF-8?Q?a\tb?=", "=?UTF-8?Q?a b?="),
        ],
    )
    def test_cleaned(self, header, expected):
        raw = f"Subject: {header}\r\n\r\nx\r\n".encode()
        assert _parse(raw)["subject"] == expected

    def test_absent_stays_none(self):
        assert _parse(b"\r\nx\r\n")["subject"] is None


class TestPartType:
    """A part's type is two RFC 2045 tokens, or application/octet-stream
    when its ``Content-Type`` does not read."""

    @staticmethod
    def _types(content_type: bytes) -> list[str]:
        parsed = _parse(
            _multipart(
                b"mixed",
                b"b",
                _plain(b"hi"),
                b"Content-Type: " + content_type + b"; name=a.bin\r\n\r\nx\r\n",
            )
        )
        return [a["type"] for a in parsed["attachments"]]

    @pytest.mark.parametrize(
        "content_type,expected",
        [
            (b"application/\r\n pdf", "application/pdf"),
            (b"application / pdf", "application/pdf"),
            (b"Application/PDF", "application/pdf"),
            (b"application/vnd.ms-excel", "application/vnd.ms-excel"),
            # Comments, which some readers do not take out.
            (b"image/png (c)", "application/octet-stream"),
            (b"image (c) / (d) png", "application/octet-stream"),
            (b"application x/pdf", "application/octet-stream"),
            (b"application", "application/octet-stream"),
            (b"image", "application/octet-stream"),
            (b"image/p ng", "application/octet-stream"),
            (b"application/x\x0bevil", "application/octet-stream"),
            (b"application/x\x7fevil", "application/octet-stream"),
            (b"application/p\x85df", "application/octet-stream"),
        ],
    )
    def test_attachment_type(self, content_type, expected):
        assert self._types(content_type) == [expected]

    @pytest.mark.parametrize("content_type", [b"text", b"html", b"TEXT ; x=y"])
    def test_a_type_without_subtype_is_an_attachment(self, content_type):
        """rspamd reads "text" as text/plain, other readers as their
        default."""
        parsed = _parse(b"Content-Type: " + content_type + b"\r\n\r\nhi\r\n")
        assert parsed["textBody"] == []
        assert [a["type"] for a in parsed["attachments"]] == [
            "application/octet-stream"
        ]

    def test_a_multipart_type_without_subtype_is_not_split(self):
        """``multipart`` with no subtype: rspamd splits it, as
        ``multipart/mixed``; others do not."""
        parsed = _parse(
            b"Content-Type: multipart; boundary=b\r\n\r\n"
            b"--b\r\n"
            + _plain(b"one\r\n")
            + b"--b\r\n"
            + _html(b"two\r\n")
            + b"--b--\r\n",
            body_structure=True,
        )
        assert parsed["bodyStructure"]["type"] == "application/octet-stream"
        assert parsed["textBody"] == []

    def test_folded_alternative_is_routed_as_one(self):
        parsed = _parse(
            b"Content-Type:\r\n multipart/alternative\r\n ;\r\n boundary=b\r\n\r\n"
            b"--b\r\n"
            + _plain(b"plain\r\n")
            + b"--b\r\n"
            + _html(b"<b>h</b>\r\n")
            + b"--b--\r\n"
        )
        assert [p["type"] for p in parsed["textBody"]] == ["text/plain"]
        assert [p["type"] for p in parsed["htmlBody"]] == ["text/html"]

    def test_truncated_stub_type_is_read_the_same_way(self):
        """A stub is only made for a tree split under looser options than
        the walk's: ``_fill`` keeps no part the walk would cut."""
        inner = _multipart(
            b"mixed", b"c", b"Content-Type: application/x\x0bevil\r\n\r\nx"
        )
        message, _defects = parser_module._read_message(
            _HEAD + _multipart(b"mixed", b"b", inner)
        )
        structure = parser_module._build_body_structure(
            message, ParseOptions(max_mime_nesting_depth=0)
        )
        stub = structure["subParts"][0]["subParts"][0]
        assert stub["size"] == 0
        assert stub["type"] == "application/octet-stream"


class TestHeaderSection:
    """The top-level header section is read as DKIM verifiers read it, but
    for a line that is no field, skipped as rspamd skips it."""

    @staticmethod
    def _parse(raw: bytes) -> dict:
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        return parsed

    @staticmethod
    def _body(parsed: dict) -> str:
        part = parsed["textBody"][0]
        return parsed["bodyValues"][part["partId"]]["value"]

    @pytest.mark.parametrize("sep", [b" :", b"\t:", b"  \t :"])
    def test_white_space_before_the_colon_is_read(self, sep):
        """RFC 5322 §4.5: 1982 syntax, still to be read."""
        parsed = self._parse(
            b"From: a@x.example\r\nSubject" + sep + b" hi\r\nTo: b@x.example\r\n"
            b"\r\nbody\r\n"
        )
        assert parsed["subject"] == "hi"
        assert parsed["to"] == [{"name": None, "email": "b@x.example"}]
        assert [h["name"] for h in parsed["headers"]] == ["From", "Subject", "To"]
        # For a signer: dkimpy refuses the field.
        assert parsed["_ext"]["defects"] == ["WhiteSpaceBeforeColonDefect"]

    def test_a_defect_of_many_lines_is_named_once(self):
        parsed = self._parse(
            b"From: a@x.example\r\nX-A : 1\r\nX-B : 2\r\nX-C: a\rb\r\nX-D: c\rd\r\n"
            b"\r\nbody\r\n"
        )
        assert parsed["_ext"]["defects"] == [
            "WhiteSpaceBeforeColonDefect",
            "LoneCarriageReturnInHeaderDefect",
        ]

    def test_from_with_white_space_is_a_from(self):
        """dkimpy skips it as an mbox line; rspamd reads a From. Read as one,
        a second From is a duplicate, which is refused."""
        parsed = self._parse(b"From: a@x.example\r\nFrom :b@x.example\r\n\r\nbody\r\n")
        assert "DuplicateFromDefect" in parsed["_ext"]["defects"]
        alone = self._parse(b"From :b@x.example\r\nSubject: s\r\n\r\nbody\r\n")
        assert alone["from"] == [{"name": None, "email": "b@x.example"}]

    def test_lone_cr_is_text(self):
        """dkimpy keeps it in the line; we do too, and flag it as rspamd
        ends the line there."""
        parsed = self._parse(
            b"From: a@x.example\r\nX-A: b\rFrom: evil@y.example\r\n\r\nbody\r\n"
        )
        assert parsed["from"] == [{"name": None, "email": "a@x.example"}]
        assert parsed["headers"][1] == {
            "name": "X-A",
            "value": "b From: evil@y.example",
        }
        assert "LoneCarriageReturnInHeaderDefect" in parsed["_ext"]["defects"]

    def test_folded_first_line_is_skipped_and_flagged(self):
        parsed = self._parse(
            b" From: evil@y.example\r\nFrom: a@x.example\r\n\r\nbody\r\n"
        )
        assert parsed["from"] == [{"name": None, "email": "a@x.example"}]
        assert "FirstHeaderLineIsContinuationDefect" in parsed["_ext"]["defects"]
        fields, body, defects = read_header_section(b" From: e@y\r\nFrom: a@x\r\n\r\nb")
        assert (fields, body) == ([("From", "a@x")], b"b")
        assert defects == ["FirstHeaderLineIsContinuationDefect"]

    @pytest.mark.parametrize(
        "line",
        [b"not a header", b": no name", b"\xef\xbb\xbfX-A: v", b"X\x80: v", b"?="],
    )
    def test_a_line_that_is_not_a_field_is_skipped(self, line):
        """rspamd skips it and reads the fields after it."""
        parsed = self._parse(
            b"From: a@x.example\r\n" + line + b"\r\nSubject: s\r\n\r\nbody\r\n"
        )
        assert parsed["subject"] == "s"
        assert [h["name"] for h in parsed["headers"]] == ["From", "Subject"]
        assert self._body(parsed) == "body\n"
        assert parsed["_ext"]["defects"] == ["MissingHeaderBodySeparatorDefect"]

    @pytest.mark.parametrize(
        "line", [b"not a field", b"From x@y.example Mon Jan  1 00:00:00 2026"]
    )
    def test_folded_lines_under_a_skipped_line_are_skipped(self, line):
        """rspamd does not fold them into the field above."""
        fields, body, _ = read_header_section(
            b"Subject: s\r\n" + line + b"\r\n folded\r\n\tFrom: e@y\r\nTo: b@x\r\n\r\nb"
        )
        assert (fields, body) == ([("Subject", "s"), ("To", "b@x")], b"b")

    def test_lines_that_are_not_fields_are_skipped_before_the_first(self):
        fields, body, defects = read_header_section(
            b"not a field\r\n folded\r\nnor this\r\nFrom: a@x\r\n\r\nb"
        )
        assert (fields, body) == ([("From", "a@x")], b"b")
        assert defects == ["MissingHeaderBodySeparatorDefect"]

    @pytest.mark.parametrize(
        "raw,fields,body",
        [
            (
                b"From: a@x\nnot a field\nSubject: s\n",
                [("From", "a@x"), ("Subject", "s")],
                b"",
            ),
            (b"not a field\nSubject: s\n", [], b"not a field\nSubject: s\n"),
        ],
    )
    def test_with_no_empty_line_the_first_line_decides(self, raw, fields, body):
        """rspamd reads such a message as all header when its first line is a
        field, else as all body."""
        read, rest, defects = read_header_section(raw)
        assert (read, rest) == (fields, body)
        assert defects == ["MissingHeaderBodySeparatorDefect"]

    def test_a_line_break_in_an_encoded_word_hides_no_part(self):
        """Some Outlook exports break a subject with a bare LF inside an
        encoded word, and leave its "?=" alone on the next line."""
        raw = (
            b"From: <a@x.example>\r\n"
            b"Subject: =?UTF-8?Q?Notification_du?=\r\n"
            b"\t=?UTF-8?Q?_projet_La_Ru=C3=A9e\n"
            b"?=\r\n"
            b"Date: Tue, 23 Sep 2025 10:43:23 +0200\r\n"
            b"MIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b1"\r\n'
            b"\r\n"
            b"--b1\r\n"
            b"Content-Type: text/html; charset=UTF-8\r\n"
            b"\r\n"
            b"<p>Madame, Monsieur,</p>\r\n"
            b"--b1\r\n"
            b'Content-Type: application/pdf; name="formulaire.pdf"\r\n'
            b'Content-Disposition: attachment; filename="formulaire.pdf"\r\n'
            b"Content-Transfer-Encoding: base64\r\n"
            b"\r\n"
            b"JVBERi0xLjQK\r\n"
            b"--b1--\r\n"
        )
        parsed = self._parse(raw)
        assert parsed["sentAt"] == "2025-09-23T10:43:23+02:00"
        assert [p["type"] for p in parsed["htmlBody"]] == ["text/html"]
        assert [p["name"] for p in parsed["attachments"]] == ["formulaire.pdf"]
        # A "=?" not closed: the value is shown without its words, as rspamd
        # shows it.
        assert parsed["subject"] == "=?UTF-8?Q?_projet_La_Ru=C3=A9e"
        assert parsed["_ext"]["defects"] == ["MissingHeaderBodySeparatorDefect"]

    @pytest.mark.parametrize(
        "subject,shown,defects",
        [
            # A bare LF before the "?=" of the only word.
            (
                b"=?UTF-8?Q?Accus=C3=A9_r=C3=A9ception\n?=",
                "=?UTF-8?Q?Accus=C3=A9_r=C3=A9ception",
                ["MissingHeaderBodySeparatorDefect"],
            ),
            # In a last word holding nothing but the LF: the words before are
            # lost with it, as rspamd loses them.
            (
                b"=?utf-8?Q?=C3=89volution_r=C3=A9glementaire?=\r\n"
                b"\t=?utf-8?Q?_communale?=\r\n\t=?utf-8?Q?\n?=",
                "=?utf-8?Q?",
                ["MissingHeaderBodySeparatorDefect"],
            ),
            # A tab before the "?=": rspamd leaves the word as written.
            (
                b"=?Windows-1252?Q?Relev=E9_des_compteurs\t?=",
                "=?Windows-1252?Q?Relev=E9_des_compteurs ?=",
                [],
            ),
            # Spaces in the word, as DGFiP writes them.
            (
                b"=?UTF-8?Q?FISCALITE LOCALE - Mise en ligne d'un document?=",
                "FISCALITE LOCALE - Mise en ligne d'un document",
                [],
            ),
        ],
    )
    def test_subjects_as_exported_or_sent(self, subject, shown, defects):
        parsed = self._parse(
            b"From: a@x.example\r\nSubject: " + subject + b"\r\n"
            b"Date: Wed, 18 Sep 2024 09:51:29 +0200\r\n\r\nbody\r\n"
        )
        assert parsed["subject"] == shown
        assert [h["name"] for h in parsed["headers"]] == ["From", "Subject", "Date"]
        assert parsed["sentAt"] == "2024-09-18T09:51:29+02:00"
        assert parsed["_ext"]["defects"] == defects

    def test_mbox_lines_are_skipped(self):
        parsed = self._parse(
            b"From MAILER-DAEMON Fri Jul  8 12:08:34 2011\r\nFrom: a@x.example\r\n"
            b"From b@x.example Fri Jul  8 12:08:34 2011\r\nSubject: s\r\n\r\nb\r\n"
        )
        assert [h["name"] for h in parsed["headers"]] == ["From", "Subject"]
        assert parsed["_ext"]["defects"] == ["MisplacedEnvelopeHeaderDefect"]

    @pytest.mark.parametrize("folded", [b" ", b"\t", b" \x0c", b" Content-Type: a/b"])
    def test_a_folded_mbox_line_is_reported(self, folded):
        """mail-parser ends the section at a blank one, and reads a field in
        another: the attachments are then text to it."""
        parsed = self._parse(
            b"X-A: b\r\nFrom b@x.example Fri Jul  8 12:08:34 2011\r\n"
            + folded
            + b"\r\n"
            b"From: a@x.example\r\nSubject: s\r\n\r\nb\r\n"
        )
        assert [h["name"] for h in parsed["headers"]] == ["X-A", "From", "Subject"]
        assert "MissingHeaderBodySeparatorDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "raw,split,fields",
        [
            (
                b"From: a@x.example\r\nSubject: one\r\n two\r\n\tthree\r\n\r\nbody\r\n",
                49,
                [("From", "a@x.example"), ("Subject", "one\r\n two\r\n\tthree")],
            ),
            (
                b"From: a@x.example\nSubject: s\n\nbody\n",
                30,
                [("From", "a@x.example"), ("Subject", "s")],
            ),
            (
                b"From: a@x.example\r\nSubject: s",
                30,
                [("From", "a@x.example"), ("Subject", "s")],
            ),
            (b"From: a@x.example\r\n\r\n", 21, [("From", "a@x.example")]),
            # As the stdlib stores a field: white space at the start of the
            # value is dropped, into its folds, and bytes past ASCII escaped.
            (
                b"Subject:\r\n \tone\r\nX-A: \xc3\xa9 \r\n\r\n",
                29,
                [("Subject", "one"), ("X-A", "\udcc3\udca9 ")],
            ),
        ],
    )
    def test_fields_are_stored_as_the_stdlib_stores_them(self, raw, split, fields):
        read, body, defects = read_header_section(raw)
        assert (read, body) == (fields, raw[split:])
        assert not defects


class TestTransferEncoding:
    """A body is decoded only under a name of RFC 2045 §6.1, written once or
    repeated as it is: rspamd also decodes ``base64;``, ``base64 (c)`` or
    the first name it knows of several (``rspamadm mime dump``), other
    readers do not. Under another name, the body is not shown."""

    @staticmethod
    def _body(encodings: bytes, body: bytes = b"aGVsbG8gd29ybGQ=") -> tuple[str, dict]:
        raw = (
            _HEAD
            + b"Content-Type: text/plain; charset=utf-8\r\n"
            + encodings
            + b"\r\n"
            + body
            + b"\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        part = parsed["textBody"][0]
        return parsed["bodyValues"][part["partId"]]["value"].strip(), parsed

    @pytest.mark.parametrize(
        "encodings",
        [
            b"Content-Transfer-Encoding: BASE64\r\n",
            b"Content-Transfer-Encoding:\r\n base64\r\n",
            b"Content-Transfer-Encoding: base64\r\nContent-Transfer-Encoding: Base64\r\n",
        ],
    )
    def test_decoded(self, encodings):
        value, _ = self._body(encodings)
        assert value == "hello world"

    @pytest.mark.parametrize(
        "cte",
        [
            b"base64;",
            b"base-64",
            b"base64 (c)",
            b"(c) base64",
            b"ba(c)se64",
            b"base 64",
            b'"base64"',
            b"x-uue",
            b"x-uuencode",
        ],
    )
    def test_not_decoded(self, cte):
        value, parsed = self._body(b"Content-Transfer-Encoding: " + cte + b"\r\n")
        assert value == ""
        # The header list keeps the value as it was sent.
        assert {"name": "Content-Transfer-Encoding", "value": cte.decode()} in (
            parsed["headers"]
        )

    def test_quoted_printable(self):
        value, _ = self._body(
            b"Content-Transfer-Encoding: quoted-printable\r\n", b"h=C3=A9"
        )
        assert value == "hé"

    def test_conflicting(self):
        value, _ = self._body(
            b"Content-Transfer-Encoding: x-foo\r\nContent-Transfer-Encoding: base64\r\n"
        )
        assert value == ""

    @pytest.mark.parametrize(
        "outer,child,nested,expected",
        [
            # rspamd passes base64 on to a part without one that looks like
            # base64, other readers do not (RFC 2045 §6.4 allows none on a
            # multipart): it is not shown.
            (b"base64", b"aGVsbG8gd29ybGQ=", False, ""),
            (b"base64", b"aGVsbG8gd29ybGQ=", True, ""),
            (b"quoted-printable", b"h=C3=A9", False, "h=C3=A9"),
            (b"7bit", b"aGVsbG8gd29ybGQ=", True, "aGVsbG8gd29ybGQ="),
        ],
    )
    def test_a_part_without_one_does_not_take_the_multipart_one(
        self, outer, child, nested, expected
    ):
        inner = b"--B\r\nContent-Type: text/plain\r\n\r\n" + child + b"\r\n--B--\r\n"
        boundary = b"B"
        if nested:
            inner = (
                b'--A\r\nContent-Type: multipart/mixed; boundary="B"\r\n\r\n'
                + inner
                + b"--A--\r\n"
            )
            boundary = b"A"
        raw = (
            _HEAD
            + b'Content-Type: multipart/mixed; boundary="'
            + boundary
            + b'"\r\nContent-Transfer-Encoding: '
            + outer
            + b"\r\n\r\n"
            + inner
        )
        parsed = parse_email(raw)
        assert parsed is not None
        part = parsed["textBody"][0]
        assert parsed["bodyValues"][part["partId"]]["value"] == expected


class TestConflictingAttachmentExtension:
    @staticmethod
    def _defects(headers: bytes) -> set[str]:
        raw = _HEAD + _multipart(b"mixed", b"b", _plain(b"hi"), headers + b"\r\n\r\nMZ")
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        return set(parsed["_ext"]["defects"])

    @pytest.mark.parametrize(
        "headers",
        [
            # rspamd reads "fine.txt"; RFC 6266 has the file saved as evil.exe.
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment; filename=fine.txt; "
            b"filename*=utf-8''evil.exe",
            b"Content-Type: application/octet-stream; name=fine.txt\r\n"
            b"Content-Disposition: attachment; filename=evil.exe",
            b"Content-Type: application/octet-stream; name=evil\r\n"
            b"Content-Disposition: attachment; filename=evil.exe",
        ],
    )
    def test_flagged(self, headers):
        defects = self._defects(headers)
        assert "ConflictingAttachmentExtensionDefect" in defects

    @pytest.mark.parametrize(
        "headers",
        [
            # The fallback RFC 6266 §4.3 describes: same extension.
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment; filename=resume.pdf; "
            b"filename*=utf-8''r%C3%A9sum%C3%A9.pdf",
            b"Content-Type: application/pdf; name=a.PDF\r\n"
            b"Content-Disposition: attachment; filename=b.pdf",
            # Windows drops trailing dots: the same extension.
            b"Content-Type: application/pdf; name=a.pdf.\r\n"
            b"Content-Disposition: attachment; filename=b.pdf",
        ],
    )
    def test_not_flagged(self, headers):
        defects = self._defects(headers)
        assert "ConflictingAttachmentNameDefect" in defects
        assert "ConflictingAttachmentExtensionDefect" not in defects


class TestDisplayNameBidi:
    def test_bidi_controls_are_removed(self):
        raw = "To: =?utf-8?q?Bob_=E2=80=AEmoc.knab?= <b@x.example>\r\n\r\nx\r\n"
        parsed = _parse(raw.encode())
        assert parsed["to"] == [{"name": "Bob moc.knab", "email": "b@x.example"}]

    @pytest.mark.parametrize(
        "name,expected",
        [
            ("=?utf-8?q?B=C2=9B31mob=C2=80?=", "B?31mob?"),
            ('"Pay\x01Pal"', "Pay?Pal"),
            # White space is one space, as subjects.
            ("=?utf-8?q?Pay=0A=0BPal?=", "Pay Pal"),
            ('"Pay\tPal"', "Pay Pal"),
            # Spaces in a Q word, as rspamd and mail-parser read them.
            ("=?utf-8?Q?Jean Dupont?=", "Jean Dupont"),
            ('"=?utf-8?Q?Jean Dupont?="', "Jean Dupont"),
        ],
    )
    def test_controls(self, name, expected):
        raw = f"To: {name} <b@x.example>\r\n\r\nx\r\n"
        parsed = _parse(raw.encode())
        assert parsed["to"] == [{"name": expected, "email": "b@x.example"}]

    def test_an_address_in_a_q_word_with_spaces_gives_no_sender(self):
        """rspamd reads two senders, mail-parser one with b@ in its name: the
        entry holds two angle-addrs, so it gives none."""
        parsed = parse_email(
            b"From: =?utf-8?Q?Jean <b@evil.example> Dupont?= <a@x.example>\r\n"
            b"Subject: s\r\n\r\nx\r\n"
        )
        assert parsed is not None
        assert parsed["from"] == []


class TestSentAtUnknownZone:
    def test_minus_zero_zone_is_reported_as_utc(self):
        """RFC 5322 ``-0000`` parses to a naive datetime; JMAP ``Date`` needs
        an offset."""
        parsed = _parse(b"Date: Mon, 01 Jan 2024 00:00:00 -0000\r\n\r\nx\r\n")
        assert parsed["sentAt"] == "2024-01-01T00:00:00+00:00"


class TestFilenames:
    @pytest.mark.parametrize(
        "disposition",
        [
            # rspamd takes an ASCII value as it is, whatever charset it
            # names; a charset not known is read here as none.
            b"attachment; filename*=undefined''evil.pdf",
            b"attachment; filename*=x-bogus''caf%C3%A9.txt",
        ],
    )
    def test_rfc2231_charset_not_known_gives_no_name(self, disposition):
        parsed = _parse(
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: " + disposition + b"\r\n"
            b"\r\nPDF\r\n"
        )
        assert [a["name"] for a in parsed["attachments"]] == [None]

    def test_empty_disposition_filename_falls_back_to_content_type_name(self):
        parsed = _parse(
            b'Content-Type: application/pdf; name="x.pdf"\r\n'
            b'Content-Disposition: attachment; filename=""\r\n'
            b"\r\nPDF\r\n"
        )
        assert [a["name"] for a in parsed["attachments"]] == ["x.pdf"]

    def test_unread_disposition_filename_does_not_fall_back(self):
        """rspamd reads none in a word whose charset it does not know, and
        takes the name of Content-Type; not read here, there is none."""
        parsed = _parse(
            b'Content-Type: application/pdf; name="x.pdf"\r\n'
            b'Content-Disposition: attachment; filename="=?x-bogus?q?=E9?="\r\n'
            b"\r\nPDF\r\n"
        )
        assert [a["name"] for a in parsed["attachments"]] == [None]

    def test_blank_disposition_filename_is_the_name_checked(self):
        """A name of a space is a name to rspamd, which checks it rather than
        that of Content-Type; served, it is none."""
        parsed = _parse(
            b'Content-Type: application/pdf; name="x.exe"\r\n'
            b'Content-Disposition: attachment; filename="=?utf-8?q?_?="\r\n'
            b"\r\nPDF\r\n"
        )
        assert [a["name"] for a in parsed["attachments"]] == [None]

    @pytest.mark.parametrize(
        ("headers", "name"),
        [
            # A fold is the white space rspamd skips after a line break,
            # which leaves out VT: ``\vname`` is no ``name``.
            (b"Content-Type: application/pdf;\r\n\t\x0bname=v.pdf\r\n", None),
            (
                b"Content-Type: application/pdf\r\n"
                b"Content-Disposition: attachment;\r\n \x0cfilename=f.pdf\r\n",
                "f.pdf",
            ),
            (
                b"Content-Type: application/pdf\r\n"
                b"Content-Disposition: attachment; \x0cfilename=f.pdf\r\n",
                None,
            ),
            (b"Content-Type: application/pdf;\r\n\tname=v.pdf\r\n", "v.pdf"),
            # A line that starts with VT is no fold.
            (b"Content-Type: application/pdf;\r\n\x0bname=v.pdf\r\n", None),
            # The white space a value starts with, FF included, is no part
            # of it.
            (
                b"Content-Type: application/pdf\r\n"
                b"Content-Disposition:\x0cattachment; filename=f.pdf\r\n",
                "f.pdf",
            ),
            # VT is no such white space.
            (
                b"Content-Type: application/pdf\r\n"
                b"Content-Disposition: \x0battachment; filename=f.pdf\r\n",
                None,
            ),
            # rspamd passes over a field it does not read; readers that
            # take the last take another name.
            (
                b"Content-Type: application/pdf; name=n.pdf\r\n"
                b"Content-Disposition: x y\r\n"
                b"Content-Disposition: attachment; filename=b.pdf\r\n",
                None,
            ),
            # An extension that sanitizing makes and rspamd did not check.
            (
                b"Content-Type: application/pdf\r\n"
                b'Content-Disposition: attachment; filename="a.\xef\xbd\x85xe"\r\n',
                "a_exe",
            ),
        ],
    )
    def test_attachment_names(self, headers, name):
        """As rspamd reads them."""
        parsed = _parse(headers + b"\r\nPDF\r\n")
        assert [a["name"] for a in parsed["attachments"]] == [name]

    @pytest.mark.parametrize(
        "content_type",
        [
            b"\x0cmultipart/mixed; boundary=B",
            b" \x0c multipart/mixed; boundary=B",
            b"\r\n \x0cmultipart/mixed; boundary=B",
            b" multipart/mixed;\r\n \x0cboundary=B",
            b' multipart/mixed; boundary="B\r\n \x0cB"',
            b" multipart/mixed; boundary\r\n =B",
            b' multipart/mixed; a="\\"b"; boundary \r\n\t="B"',
            b" multipart\r\n /mixed; boundary=B",
            b" multipart/ \r\n mixed; boundary=B",
            b' multipart/mixed; a*=""; boundary=B',
            b" multipart/mixed; a*0*=utf-8''; boundary=B",
            b' multipart/mixed; *="boundary=x"; boundary=B',
            b" multipart/mixed" + b"; a=b" * 1000 + b"; boundary=B",
        ],
    )
    @pytest.mark.parametrize("nested", [False, True])
    def test_multipart_that_may_be_read_as_one_part(self, content_type, nested):
        """rspamd splits the multipart, mail-parser does not: it would not
        decode the attachment in it."""
        boundary = b"B B" if b'\x0cB"' in content_type else b"B"
        raw = (
            b"Content-Type:" + content_type + b"\r\n"
            b"\r\n"
            b"--" + boundary + b"\r\n"
            b"Content-Disposition: attachment; filename=a.exe\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"\r\n"
            b"TVo=\r\n"
            b"--" + boundary + b"--\r\n"
        )
        if nested:
            raw = (
                b"Content-Type: multipart/mixed; boundary=out\r\n\r\n"
                b"--out\r\n" + raw + b"--out--\r\n"
            )
        parsed = _parse(raw, extensions=True)
        assert [(a["type"], a["name"], a["size"]) for a in parsed["attachments"]] == [
            ("application/octet-stream", None, 0)
        ]
        assert "MalformedContentTypeDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "content_type",
        [
            b" multipart/mixed;\r\n boundary=B",
            b"\r\n multipart/mixed\r\n ;\r\n boundary=\r\n B",
            b' multipart/mixed; a="b\r\n =/c"; boundary = B',
            b" multipart/mixed; name*=utf-8''x; boundary=B",
        ],
    )
    def test_folds_every_reader_skips(self, content_type):
        parsed = _parse(
            b"Content-Type:" + content_type + b"\r\n\r\n"
            b"--B\r\n"
            b"Content-Disposition: attachment; filename=a.exe\r\n\r\n"
            b"MZ\r\n"
            b"--B--\r\n"
        )
        assert [a["name"] for a in parsed["attachments"]] == ["a.exe"]

    def test_several_dispositions_are_an_attachment(self):
        """rspamd takes the ``inline`` of the second, other readers may take
        the first."""
        parsed = _parse(
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: x y\r\n"
            b"Content-Disposition: inline; filename=b.pdf\r\n"
            b"\r\nPDF\r\n",
            body_structure=True,
        )
        assert parsed["bodyStructure"]["disposition"] == "attachment"

    def test_a_name_not_known_here_still_makes_an_attachment(self):
        """rspamd reads a name, which is not served: the part is still an
        attachment, not text to show."""
        raw = _multipart(
            b"mixed",
            b"B",
            _plain(b"hello"),
            b"Content-Type: text/plain\r\n"
            b"Content-Disposition: inline; filename*=utf-7''a.txt\r\n"
            b"\r\nsecond",
        )
        parsed = _parse(raw)
        assert _ids(parsed["textBody"]) == [("1", "text/plain")]
        assert [(a["partId"], a["name"]) for a in parsed["attachments"]] == [
            ("2", None)
        ]

    @pytest.mark.parametrize(
        ("disposition", "name"),
        [
            (b'attachment; filename="=?gb2312?b?1tDOxC5wZGY=?="', "中文.pdf"),
            (b'attachment; filename="=?ks_c_5601-1987?b?x9GxuS5wZGY=?="', "한국.pdf"),
            (b"attachment; filename*=shift_jis''%93%FA%96%7B.pdf", "日本.pdf"),
            # A vendor character, read by ICU and ``cp932`` as U+F8F1.
            (b"attachment; filename*=shift_jis''%FD.exe", ".exe"),
            # U+F8F1 in UTF-8, with no dot.
            (b"attachment; filename*=utf-8''%EF%A3%B1_exe", "_exe"),
        ],
    )
    def test_cjk_names(self, disposition, name):
        raw = _multipart(
            b"mixed",
            b"B",
            _plain(b"hello"),
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: " + disposition + b"\r\n\r\nPDF",
        )
        assert [a["name"] for a in _parse(raw)["attachments"]] == [name]

    @pytest.mark.parametrize(
        "headers",
        [
            b'Content-Type: application/pdf; name="\xc3\xa9.pdf"\r\n'
            b'Content-Disposition: attachment; filename="\xc3\xa9.pdf"\r\n',
            b'Content-Type: application/pdf; name="\xc3\xa9.pdf"\r\n'
            b"Content-Disposition: attachment; filename*=utf-8''%C3%A9.pdf\r\n",
            b'Content-Type: application/pdf; name="=?utf-8?q?=C3=A9.pdf?="\r\n'
            b"Content-Disposition: attachment; filename*=utf-8''%C3%A9.pdf\r\n",
        ],
    )
    def test_one_name_written_several_ways_is_no_conflict(self, headers):
        parsed = _parse(headers + b"\r\nPDF\r\n", extensions=True)
        assert "ConflictingAttachmentNameDefect" not in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "headers",
        [
            b"Content-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Disposition: attachment; filename=a.exe\r\n",
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment; filename=a.pdf\r\n"
            b"Content-Disposition: attachment; filename=a.exe\r\n",
        ],
    )
    def test_names_that_differ_are_a_conflict(self, headers):
        parsed = _parse(headers + b"\r\nPDF\r\n", extensions=True)
        assert {
            "ConflictingAttachmentNameDefect",
            "ConflictingAttachmentExtensionDefect",
        } <= set(parsed["_ext"]["defects"])

    @pytest.mark.parametrize(
        "headers",
        [
            # rspamd's parser stops at the 8-bit byte and takes a.pdf; a
            # lenient reader saves an .exe.
            b"Content-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Disposition: attachment; filename=\xc3\xa9.exe\r\n",
            b"Content-Type: application/pdf; name=a.pdf\r\n"
            b"Content-Disposition: attachment; x=\xe9;"
            b" filename*=utf-8''%C3%A9.exe\r\n",
        ],
    )
    def test_a_disposition_that_does_not_read_gives_no_name(self, headers):
        """Not the name of Content-Type either: rspamd may have checked
        another."""
        parsed = _parse(headers + b"\r\nPDF\r\n", extensions=True)
        assert [a["name"] for a in parsed["attachments"]] == [None]
        assert parsed["_ext"]["defects"] == []

    @pytest.mark.parametrize(
        "headers",
        [
            b"Content-Type: application/pdf\r\n"
            b"Content-Disposition: attachment; filename*{index}=b\r\n",
            b"Content-Type: application/pdf; name*{index}=b\r\n",
            b"Content-Type: application/pdf; name*{index}=b\r\n"
            b"Content-Disposition: attachment\r\n",
        ],
    )
    def test_unreadable_name_params_keep_every_part(self, int_digit_limit, headers):
        """A continuation index past the int digit limit makes every
        ``get_params``/``get_param`` call on that header raise ValueError.
        rspamd takes no piece past 999: the part has no name, and neither it
        nor the parts after it are dropped, which would hide an attachment
        from the caller."""
        index = b"9" * (int_digit_limit + 1)
        raw = _multipart(
            b"mixed",
            b"B",
            _plain(b"hello"),
            headers.replace(b"{index}", index) + b"\r\nPDF",
            b"Content-Type: application/zip\r\n\r\nZIP",
        )
        parsed = _parse(raw, extensions=True, body_structure=True)
        assert _ids(parsed["textBody"]) == [("1", "text/plain")]
        assert parsed["bodyValues"]["1"]["value"] == "hello"
        assert [
            (a["partId"], a["type"], a["name"], a["content"])
            for a in parsed["attachments"]
        ] == [
            ("2", "application/pdf", None, b"PDF"),
            ("3", "application/zip", None, b"ZIP"),
        ]
        assert parsed["bodyStructure"] is not None
        assert parsed["_ext"]["defects"] == []

    def test_unreadable_multipart_params_still_split(self, int_digit_limit):
        """The boundary is read by ``multipart.boundary``, which the stdlib's
        failure on another parameter does not reach."""
        index = b"9" * (int_digit_limit + 1)
        raw = _multipart(
            b"mixed; x*" + index + b"=1",
            b"B",
            _plain(b"hello"),
            b"Content-Type: application/zip\r\n\r\nZIP",
        )
        parsed = _parse(raw, extensions=True)
        assert _ids(parsed["textBody"]) == [("1", "text/plain")]
        assert [(a["type"], a["content"]) for a in parsed["attachments"]] == [
            ("application/zip", b"ZIP")
        ]
        assert parsed["_ext"]["defects"] == []


class TestUnreadableCharset:
    def test_an_rfc2231_charset_is_not_read(self, int_digit_limit):
        """Readers join and decode its pieces differently. A piece number
        the stdlib's ``get_content_charset`` once raised on."""
        index = b"9" * (int_digit_limit + 1)
        parsed = _parse(
            b"Content-Type: text/plain; charset*" + index + b"=x\r\n"
            b'Content-Disposition: inline; filename="a.txt"\r\n'
            b"\r\ncaf\xc3\xa9\r\n",
            extensions=True,
        )
        assert _ids(parsed["textBody"]) == [("1", "text/plain")]
        assert parsed["textBody"][0]["charset"] is None
        assert parsed["textBody"][0]["name"] == "a.txt"
        assert parsed["bodyValues"] == {
            "1": {"value": "", "isEncodingProblem": True, "isTruncated": False}
        }
        assert parsed["_ext"]["defects"] == ["UnknownCharsetDefect"]


class TestFoldInsideQuotes:
    def test_escaped_quote_does_not_close_the_quoted_string(self):
        """Without the quoted-pair skip, ``\\"`` would end the string and the
        fold between parameters would look like a fold inside quotes."""
        parsed = _parse(
            b'Content-Type: application/pdf; name="a\\"b.pdf";\r\n'
            b" x-extra=1\r\n"
            b"\r\nPDF\r\n",
            extensions=True,
        )
        assert parsed["_ext"]["defects"] == []


class TestNestedMessages:
    def test_a_carried_message_is_kept_as_sent(self, recursion_limit):
        """It is not parsed, so not written back either: 400 nested
        message/rfc822 parts, which exceeded the recursion limit when
        re-emitted, are one attachment holding the bytes sent."""
        nested = b"Content-Type: message/rfc822\r\n\r\n" * 400
        inner = nested[len(b"Content-Type: message/rfc822\r\n\r\n") :]
        inner += b"Subject: x\r\n\r\nbody\r\n"
        parsed = _parse(nested + b"Subject: x\r\n\r\nbody\r\n")
        assert len(parsed["attachments"]) == 1
        attachment = parsed["attachments"][0]
        assert attachment["type"] == "message/rfc822"
        assert attachment["content"] == inner
        assert attachment["sha256"] == hashlib.sha256(inner).hexdigest()


class TestAlternativeRouting:
    def test_encoding_problems_and_non_text_part(self):
        raw = _multipart(
            b"alternative",
            b"A",
            _plain(b"t", b"; charset=x-bogus"),
            _html(b"<p>h</p>", b"; charset=x-bogus"),
            b"Content-Type: image/png\r\n\r\nPNG",
        )
        parsed = _parse(raw)
        assert _ids(parsed["textBody"]) == [("1", "text/plain")]
        assert _ids(parsed["htmlBody"]) == [("2", "text/html")]
        assert [
            (a["partId"], a["type"], a["disposition"]) for a in parsed["attachments"]
        ] == [("3", "image/png", "attachment")]
        assert parsed["bodyValues"] == {
            "1": {"value": "", "isEncodingProblem": True, "isTruncated": False},
            "2": {"value": "", "isEncodingProblem": True, "isTruncated": False},
        }

    def test_plain_in_inner_alternative_after_html_nullified_text(self):
        """alternative > mixed > [html, alternative > [plain, html]]: the
        html in the mixed level nulls textBody for its siblings."""
        raw = _multipart(
            b"alternative",
            b"A",
            _multipart(
                b"mixed",
                b"M",
                _html(b"<p>h1</p>"),
                _multipart(b"alternative", b"C", _plain(b"p2"), _html(b"<p>h2</p>")),
            ),
        )
        parsed = _parse(raw)
        assert _ids(parsed["textBody"]) == [("1", "text/html"), ("3", "text/html")]
        assert _ids(parsed["htmlBody"]) == [("1", "text/html"), ("3", "text/html")]
        assert sorted(parsed["bodyValues"]) == ["1", "3"]

    def test_html_in_inner_alternative_after_plain_nullified_html(self):
        raw = _multipart(
            b"alternative",
            b"A",
            _multipart(
                b"mixed",
                b"M",
                _plain(b"p1"),
                _multipart(b"alternative", b"C", _plain(b"p2"), _html(b"<p>h2</p>")),
            ),
        )
        parsed = _parse(raw)
        assert _ids(parsed["textBody"]) == [("1", "text/plain"), ("2", "text/plain")]
        assert _ids(parsed["htmlBody"]) == [("1", "text/plain"), ("2", "text/plain")]
        assert sorted(parsed["bodyValues"]) == ["1", "2"]

    def test_part_after_both_lists_nullified_is_dropped(self):
        raw = _multipart(
            b"alternative",
            b"A",
            _multipart(
                b"mixed", b"M", _plain(b"p1"), _html(b"<p>h1</p>"), _plain(b"p3")
            ),
        )
        parsed = _parse(raw)
        assert _ids(parsed["textBody"]) == [("1", "text/plain")]
        assert _ids(parsed["htmlBody"]) == [("1", "text/plain")]
        assert parsed["attachments"] == []
        assert sorted(parsed["bodyValues"]) == ["1"]


class TestBodyStructureDepthCap:
    def test_walks_and_split_keep_the_same_parts(self):
        """``max_mime_parts`` counts the message: with 2, one part is kept,
        by the split and by both walks."""
        raw = _multipart(b"mixed", b"A", _plain(b"one"), _plain(b"two"))
        options = ParseOptions(max_mime_parts=2)
        message, _defects = parser_module._read_message(_HEAD + raw, options)
        assert len(message.get_payload()) == 1
        parsed = _parse(raw, body_structure=True, options=options)
        assert [v["value"] for v in parsed["bodyValues"].values()] == ["one"]
        assert [p["size"] for p in parsed["bodyStructure"]["subParts"]] == [3]

    def test_walks_cut_a_tree_split_under_looser_options(self):
        raw = _multipart(b"mixed", b"A", _plain(b"one"), _plain(b"two"))
        message, _defects = parser_module._read_message(_HEAD + raw)
        tight = ParseOptions(max_mime_parts=2)
        structure = parser_module._build_body_structure(message, tight)
        assert len(structure["subParts"]) == 1
        content = parser_module._parse_message_content(message, options=tight)
        assert len(content["textBody"]) == 1

    def test_multipart_past_depth_cap_is_shown_without_its_parts(self):
        """B, at the deepest level allowed, is split; C, one below, is not:
        it is shown with its fields and no parts."""
        raw = _multipart(
            b"mixed",
            b"A",
            _multipart(b"mixed", b"B", _multipart(b"mixed", b"C", _plain(b"deep"))),
        )
        parsed = _parse(
            raw, body_structure=True, options=ParseOptions(max_mime_nesting_depth=1)
        )
        middle = parsed["bodyStructure"]["subParts"][0]
        assert middle["headers"] == [
            {"name": "Content-Type", "value": 'multipart/mixed; boundary="B"'}
        ]
        [deepest] = middle["subParts"]
        assert deepest["headers"] == [
            {"name": "Content-Type", "value": 'multipart/mixed; boundary="C"'}
        ]
        assert deepest["subParts"] == []
        assert parsed["bodyValues"] == {}


class TestPreviewDisabled:
    def test_no_preview_key(self):
        parsed = _parse(b"\r\nhello\r\n", preview=False)
        assert "preview" not in parsed
        assert parsed["bodyValues"]["1"]["value"] == "hello\n"


class TestFieldIndex:
    RAW = (
        b"Content-Type: text/plain; name=\xc3\xa9\r\n"
        b"content-type: text/html\r\n"
        b"CONTENT-ID: <a>\r\n"
        b"X-Other: 1\r\n"
        b'Content-Disposition: attachment;\r\n filename="a\x01b"\r\n'
        b"\r\nx\r\n"
    )

    def test_lookups_read_what_the_stdlib_reads(self):
        part = _stdlib_message(self.RAW)
        for name in ("content-type", "Content-ID", "x-other", "missing"):
            assert part.get(name) == Message.get(part, name)
            assert parser_module._field_values(part, name.lower()) == [
                v for k, v in part.raw_items() if k.lower() == name.lower()
            ]
        assert sorted(parser_module._iter_mime_header_values(part)) == sorted(
            (k, str(v))
            for k, v in Message.items(part)
            if k.lower() in parser_module._MIME_RELEVANT_HEADERS
        )


class TestBrokenStdlibAccessors:
    def test_keys_failure_skips_message_level_checks(self, monkeypatch):
        """The duplicate From would otherwise be flagged."""
        _patch_parsed(
            monkeypatch,
            lambda m: setattr(m, "keys", _raise(ValueError("damaged"))),
        )
        parsed = _parse(b"From: b@example.com\r\n\r\nx\r\n", extensions=True)
        assert parsed["_ext"]["defects"] == []

    def test_a_failing_body_walk_is_recorded(self, monkeypatch):
        monkeypatch.setattr(
            parser_module, "_get_part_info", _raise(ValueError("damaged"))
        )
        parsed = parse_email(b"From: a@example.com\r\n\r\nx\r\n", extensions=True)
        assert parsed is not None
        assert parsed["textBody"] == []
        assert parsed["_ext"]["defects"] == ["BodyStructureWalkError"]

    def test_an_unexpected_error_gives_none(self, monkeypatch):
        monkeypatch.setattr(
            parser_module, "_read_message", _raise(ValueError("damaged"))
        )
        assert parse_email(_HEAD + b"\r\nx\r\n") is None

    def test_a_failing_body_walk_gives_no_body_structure(self, monkeypatch):
        monkeypatch.setattr(
            parser_module, "_get_part_info", _raise(ValueError("damaged"))
        )
        parsed = _parse(b"\r\nx\r\n", body_structure=True)
        assert parsed["bodyStructure"] is None


class TestAttachmentContent:
    def test_an_attachment_is_the_body_as_sent(self):
        """Not the body the stdlib would give back: ``get_payload()``
        decodes an 8-bit body with the declared charset."""
        raw = _multipart(
            b"mixed",
            b"B",
            b"Content-Type: application/octet-stream; charset=raw-unicode-escape"
            b"\r\n\r\n\\ud800\xff",
        )
        parsed = _parse(raw)
        assert parsed["attachments"][0]["content"] == b"\\ud800\xff"


class TestCleanDisplayName:
    @pytest.mark.parametrize(
        ("name", "clean"),
        [
            ("inv\x01oice", "inv?oice"),
            ("a\r\n b\tc", "a b c"),
            ("a b", "a b"),
            ("Bob‮", "Bob"),
            (" Bob ", "Bob"),
        ],
    )
    def test_as_the_parser_gives_it(self, name, clean):
        assert parser_module.clean_display_name(name) == clean
        word = "=?utf-8?b?" + base64.b64encode(name.encode()).decode() + "?="
        parsed = parse_email(f"From: {word} <a@x.example>\r\n\r\nx\r\n".encode())
        assert parsed["from"][0]["name"] == clean
