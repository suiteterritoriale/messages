"""
Fuzzing tests for header values: RFC 2047 encoded words and dates.

These tests use hypothesis for property-based testing to find edge cases
and potential crashes in ``decode_rfc2047_header`` and ``parse_date``.
The address parsers are fuzzed in test_address_list.py.

Run with: pytest -m fuzz tests/test_header_values_fuzz.py
Or: make fuzz-jmap-email
"""

import os

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from jmap_email.parser import decode_rfc2047_header, parse_date

# Intensive fuzzing settings
FUZZ_SETTINGS = {
    "max_examples": int(os.environ.get("FUZZ_EXAMPLES", "10000")),
    "deadline": None,  # No time limit per example
    "suppress_health_check": [HealthCheck.too_slow, HealthCheck.data_too_large],
    # Phases are Hypothesis's defaults on purpose. ``shrink`` and
    # ``explain`` cost nothing on a green run — they only engage once a
    # failure exists, which is exactly when you want a minimal example
    # rather than the raw generated blob. ``reuse`` replays a stored
    # failure until it is fixed, which is what makes an intermittent
    # find reproducible; it needs ``.hypothesis`` to survive the
    # container, so compose mounts it.
}


# Null bytes, control characters, any code point.
evil_text = st.one_of(
    st.text(max_size=2000),
    st.binary(max_size=1000).map(
        lambda b: b.decode("latin-1")
    ),  # All byte values as chars
    st.text(
        alphabet=st.characters(blacklist_categories=()), max_size=1000
    ),  # All unicode
    st.just("\x00" * 100),  # Null bytes
    st.just("\r\n" * 50),  # CRLF spam
    st.just("<" * 100 + ">" * 100),  # Angle bracket spam
    st.just("@" * 100),  # At sign spam
    st.just(":" * 50 + ";" * 50),  # Group syntax chars
    st.text(
        alphabet="\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d",
        max_size=200,
    ),  # Control chars
)

# Date-shaped evil inputs. ``evil_text`` alone never reaches the interesting
# half of ``parse_date``: unstructured text does not survive ``parsedate_tz``,
# so it only ever exercises the "unparseable -> None" branch. These keep the
# RFC 5322 shape and attack the numeric fields instead, which is where the
# stdlib builds a ``datetime``/``timedelta`` and can overflow a C int.
evil_number = st.one_of(
    st.integers(min_value=-100, max_value=100),
    st.integers(min_value=0, max_value=10**30),
    st.integers(min_value=-(10**30), max_value=0),
    st.sampled_from([2**31 - 1, 2**31, 2**63, 9999999999, 0, -1]),
)

evil_date = st.one_of(
    st.builds(
        lambda day, year, hh, mm, ss, sign, zone: (
            f"Mon, {day} Jan {year} {hh}:{mm}:{ss} {sign}{zone}"
        ),
        evil_number,
        evil_number,
        evil_number,
        evil_number,
        evil_number,
        st.sampled_from(["+", "-", ""]),
        evil_number.map(abs),
    ),
    # Named zones and the obsolete single-letter military ones.
    st.builds(
        lambda day, year, zone: f"{day} Jan {year} 00:00:00 {zone}",
        evil_number,
        evil_number,
        st.sampled_from(["UT", "GMT", "EST", "Z", "A", "J", "XYZZY", ""]),
    ),
    # Structure kept, separators mangled.
    st.builds(
        lambda a, b: f"Mon, 1 Jan 2024 00:00:00 +{a}{b}",
        evil_number.map(abs),
        st.text(max_size=10),
    ),
)


# Charset tokens for encoded-words. Random text only ever reaches the
# LookupError path; these are *registered* stdlib codecs that reject the
# ``bytes.decode(name, errors="replace")`` call itself (``idna`` on the
# error handler, ``undefined`` on everything, the byte-to-byte codecs
# because they are not text encodings). The charset is sender-controlled.
evil_charset = st.one_of(
    st.text(max_size=20),
    st.sampled_from(
        [
            "utf-8",
            "iso-8859-1",
            "idna",
            "undefined",
            "punycode",
            "unicode_escape",
            "raw_unicode_escape",
            "hex_codec",
            "base64_codec",
            "quopri_codec",
            "uu_codec",
            "zlib_codec",
            "bz2_codec",
            "rot_13",
        ]
    ),
)


# Header-specific evil inputs - things that commonly appear in email headers
header_evil = st.one_of(
    # RFC 2047 encoded words - malformed variants
    st.builds(
        lambda charset, encoding, text: f"=?{charset}?{encoding}?{text}?=",
        evil_charset,
        st.sampled_from(["Q", "B", "q", "b", "", "X", "QQ", "?", "\x00"]),
        st.text(max_size=100),
    ),
    # Nested encoded words
    st.builds(
        lambda t: f"=?UTF-8?Q?=3D=3FUTF-8=3FQ=3F{t}=3F=3D?=",
        st.text(max_size=50),
    ),
    # Long header folding
    st.lists(st.text(max_size=100), min_size=1, max_size=20).map("\r\n ".join),
    # Header injection attempts
    st.builds(
        lambda h, v: f"legitimate\r\n{h}: {v}",
        st.sampled_from(["Bcc", "From", "Subject", "X-Injected"]),
        st.text(max_size=50),
    ),
    # Very long unfolded lines
    st.text(min_size=1000, max_size=10000),
    # Unicode edge cases
    st.just("\ufeff" * 10),  # BOM spam
    st.just("\u200b" * 100),  # Zero-width space
    st.just("\u202e" + "evil" + "\u202c"),  # RTL override
    st.just("\ud800"),  # Lone surrogate (invalid)
    st.just("\udfff"),  # Lone surrogate (invalid)
    st.just("A\u0300" * 100),  # Combining chars
    st.text(alphabet="\u200b\u200c\u200d\u2060\ufeff", max_size=200),  # Invisible chars
    # Mixed encodings in same header
    st.builds(
        lambda a, b: f"=?UTF-8?Q?{a}?= =?ISO-8859-1?B?{b}?=",
        st.text(max_size=30),
        st.text(max_size=30),
    ),
    # Quotes and escapes
    st.just('"\\"\\"\\"" <test@test.com>'),
    st.just("'\\''\\''' <test@test.com>"),
    st.builds(
        lambda n: '"' + '\\"' * n + '"',
        st.integers(min_value=0, max_value=100),
    ),
    # Comment variations (RFC 5322)
    st.builds(
        lambda c: f"(comment {c}) name <test@test.com>",
        st.text(max_size=100),
    ),
    st.builds(
        lambda n: "(" * n + "nested" + ")" * n,
        st.integers(min_value=0, max_value=50),
    ),
    # Address literals
    st.just("user@[127.0.0.1]"),
    st.just("user@[IPv6:::1]"),
    st.builds(
        lambda ip: f"user@[{ip}]",
        st.text(max_size=50),
    ),
    # Extremely long local parts and domains
    st.builds(
        lambda l, d: f"{l}@{d}",
        st.text(min_size=100, max_size=500),
        st.text(min_size=100, max_size=500),
    ),
    # Null in various positions
    st.just("test\x00@example.com"),
    st.just("test@\x00example.com"),
    st.just("\x00test@example.com"),
    st.just("Name \x00 <test@example.com>"),
    # Line breaks in addresses
    st.just("test@exam\r\nple.com"),
    st.just("test@exam\nple.com"),
    st.just("Na\r\nme <test@example.com>"),
    # Backslash escapes
    st.builds(
        lambda n: "\\" * n + "test@example.com",
        st.integers(min_value=0, max_value=50),
    ),
)


@pytest.mark.fuzz
class TestHeaderValueFuzzing:
    """Fuzz tests for encoded-word decoding and date parsing."""

    @given(text=evil_text)
    @settings(**FUZZ_SETTINGS)
    def test_decode_email_header_text_never_crashes(self, text):
        """decode_rfc2047_header should never crash on any input."""
        result = decode_rfc2047_header(text)
        assert isinstance(result, str)

    @given(text=header_evil)
    @settings(**FUZZ_SETTINGS)
    def test_decode_email_header_shaped_input_never_crashes(self, text):
        """Same contract on header-shaped input. ``evil_text`` never forms a
        well-formed encoded-word, so it never reaches the charset lookup —
        which is where a sender-chosen codec can reject the decode call."""
        result = decode_rfc2047_header(text)
        assert isinstance(result, str)

    @given(date_str=evil_text)
    @settings(**FUZZ_SETTINGS)
    def test_parse_date_never_crashes(self, date_str):
        """parse_date should never crash on any input."""
        result = parse_date(date_str)
        assert result is None or hasattr(result, "year")

    @given(date_str=evil_date)
    @settings(**FUZZ_SETTINGS)
    def test_parse_date_shaped_input_never_crashes(self, date_str):
        """Same contract, but on input that actually reaches the stdlib's
        ``datetime`` construction — out-of-range years and numeric zones
        included. See ``evil_date`` for why ``evil_text`` cannot."""
        result = parse_date(date_str)
        assert result is None or hasattr(result, "year")
