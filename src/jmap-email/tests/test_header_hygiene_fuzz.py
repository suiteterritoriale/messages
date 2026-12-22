"""Fuzzing of the header hygiene rules: subjects, display names, part types,
and the defects a receiver refuses a message on.

Run with: pytest -m fuzz tests/test_header_hygiene_fuzz.py
"""

import base64
import os
import re
import unicodedata

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from jmap_email import parse_email, repeated_once_only_headers

FUZZ_SETTINGS = {
    "max_examples": int(os.environ.get("FUZZ_EXAMPLES", "10000")),
    "deadline": None,
    "suppress_health_check": [HealthCheck.too_slow, HealthCheck.data_too_large],
}

# Written out here rather than imported, so a change to the parser's sets
# shows up as a failure instead of moving the oracle with it.
BREAKS = set("\t\n\x0b\x0c\r\x85  ")
BIDI = set("‪‫‬‭‮⁦⁧⁨⁩")
CONTROLS = {chr(c) for c in (*range(0x20), 0x7F, *range(0x80, 0xA0))}
# Controls shown as "?": all but white space and NEL.
AS_QUESTION_MARK = CONTROLS - {"\t", "\n", "\x0b", "\x0c", "\r", "\x85"}
# The top-level header section defects a receiver refuses a message on.
MALFORMED_HEADER_SECTION = {
    "MissingHeaderBodySeparatorDefect",
    "FirstHeaderLineIsContinuationDefect",
    "LoneCarriageReturnInHeaderDefect",
}

hostile_char = st.one_of(
    st.sampled_from(sorted(BREAKS | BIDI | CONTROLS | {" ", "‎", "‏"})),
    st.characters(blacklist_categories=("Cs",)),
)
hostile_text = st.text(hostile_char, max_size=40)


def _b_word(text: str) -> str:
    # A word with no text is no encoded word for rspamd: it stays as written.
    if not text:
        return ""
    return "=?utf-8?b?" + base64.b64encode(text.encode()).decode() + "?="


def _subject_oracle(text: str) -> str:
    """One space per run of breaks and the spaces around it, the other
    controls as "?", no bidi control. Character by character, not by
    regex."""
    out: list[str] = []
    i = 0
    while i < len(text):
        j = i
        while j < len(text) and (text[j] == " " or text[j] in BREAKS):
            j += 1
        run = text[i:j]
        if run and any(c in BREAKS for c in run):
            out.append(" ")
            i = j
        elif run:
            out.append(run)
            i = j
        else:
            if text[i] in AS_QUESTION_MARK:
                out.append("?")
            elif text[i] not in BIDI:
                out.append(text[i])
            i += 1
    return unicodedata.normalize("NFC", "".join(out))


@pytest.mark.fuzz
class TestSubjectFuzzing:
    @settings(**FUZZ_SETTINGS)
    @given(text=hostile_text)
    def test_decoded_subject_matches_the_oracle(self, text):
        raw = f"From: a@x.example\r\nSubject: {_b_word(text)}\r\n\r\nb\r\n"
        parsed = parse_email(raw.encode())
        assert parsed is not None
        assert parsed["subject"] == _subject_oracle(text)

    @settings(**FUZZ_SETTINGS)
    @given(text=hostile_text, data=st.data())
    def test_a_space_in_a_q_word_reads_as_an_encoded_one(self, text, data):
        """A space written as is, which RFC 2047 forbids, reads as "_" or
        "=20" do, as rspamd and mail-parser read it."""
        if not text:
            return
        word = ""
        for char in text:
            if char == " ":
                word += data.draw(st.sampled_from([" ", "_", "=20"]))
            elif "!" <= char <= "~" and char not in "?=_":
                word += char
            else:
                word += "".join(f"={byte:02X}" for byte in char.encode())
        raw = f"From: a@x.example\r\nSubject: =?utf-8?Q?{word}?=\r\n\r\nb\r\n"
        assert parse_email(raw.encode())["subject"] == _subject_oracle(text)

    @settings(**FUZZ_SETTINGS)
    @given(text=hostile_text)
    def test_subject_has_no_control_and_is_stable(self, text):
        raw = f"From: a@x.example\r\nSubject: {_b_word(text)}\r\n\r\nb\r\n"
        subject = parse_email(raw.encode())["subject"]
        assert not set(subject) & (BREAKS | BIDI | CONTROLS)
        again = f"From: a@x.example\r\nSubject: {_b_word(subject)}\r\n\r\nb\r\n"
        assert parse_email(again.encode())["subject"] == subject


@pytest.mark.fuzz
class TestDisplayNameFuzzing:
    @settings(**FUZZ_SETTINGS)
    @given(text=hostile_text)
    @example(text="\x00\x00\x00\x00\x00\N{REPLACEMENT CHARACTER}")
    def test_name_has_no_control_or_line_break(self, text):
        raw = f"From: a@x.example\r\nTo: {_b_word(text)} <b@x.example>\r\n\r\nb\r\n"
        parsed = parse_email(raw.encode())
        [entry] = parsed["to"]
        assert entry["email"] == "b@x.example"
        name = entry["name"] or ""
        assert not set(name) & (BIDI | CONTROLS | BREAKS)
        assert name.count("?") >= sum(c in AS_QUESTION_MARK for c in text)


TYPE_RE = re.compile(r"[!#$%&'*+\-.^_`{|}~0-9a-z]+/[!#$%&'*+\-.^_`{|}~0-9a-z]+")

type_byte = st.one_of(
    st.sampled_from(
        [b"text", b"plain", b"html", b"application", b"multipart", b"mixed", b"pdf"]
    ),
    st.sampled_from(
        [b"/", b" ", b"\t", b"(", b")", b"(c)", b";", b'"', b"\\", b"=", b"\r\n "]
    ),
    st.binary(min_size=1, max_size=2),
)


@pytest.mark.fuzz
class TestPartTypeFuzzing:
    @settings(**FUZZ_SETTINGS)
    @given(pieces=st.lists(type_byte, min_size=1, max_size=8))
    def test_every_part_type_is_two_tokens(self, pieces):
        value = b"".join(pieces)
        # A bare CR or LF would end the header: pymta stores none.
        value = value.replace(b"\r\n ", b"\x00").replace(b"\r", b"").replace(b"\n", b"")
        value = value.replace(b"\x00", b"\r\n ")
        raw = (
            b"From: a@x.example\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=zz\r\n\r\n"
            b"--zz\r\nContent-Type: " + value + b"; name=a.bin\r\n\r\nx\r\n--zz--\r\n"
        )
        parsed = parse_email(raw, body_structure=True)
        if parsed is None:
            return
        parts = [*parsed["textBody"], *parsed["htmlBody"], *parsed["attachments"]]
        nodes = [parsed["bodyStructure"]]
        while nodes:
            node = nodes.pop()
            parts.append(node)
            nodes.extend(node["subParts"] or [])
        for part in parts:
            assert TYPE_RE.fullmatch(part["type"]), part["type"]


# A field name as RFC 5322 §3.6.8 spells it, and an obsolete reader that
# allows white space before the colon (§4.5). rspamd reads a header section
# this way and skips the lines that do not match.
OBS_FIELD_RE = re.compile(rb"([\x21-\x39\x3b-\x7e]+)[ \t]*:")

field_line = st.builds(
    lambda name, value: name + b": " + value,
    st.sampled_from(
        [b"From", b"Subject", b"To", b"Content-Type", b"X-A", b"from", b"Received"]
    ),
    st.sampled_from([b"a@x.example", b"s", b"text/plain", b"v (c)"]),
)
junk_line = st.one_of(
    st.sampled_from(
        [
            b"X-Pad : 1",
            b"X-Pad\t: 1",
            b"JustText",
            b"X Pad: 1",
            b": 1",
            b"From someone Mon Jan  1 00:00:00 2024",
            b"X-\xc3\xa9: 1",
            b"X-\x01: 1",
            b" continued",
            b"\tcontinued",
            b"From :a@evil.example",
            b"-----",
            b"X-A: b\rFrom: evil@y.example",
            b" From: evil@y.example",
        ]
    ),
    st.binary(min_size=1, max_size=12).map(lambda b: b.replace(b"\n", b"") or b"x"),
)


def _obs_reading(lines: list[bytes]) -> list[str]:
    """The field names rspamd reads: it also ends a line at a lone CR, and
    reads a folded first line as a field. Any other folded line goes with
    the line above it, read or skipped."""
    names: list[str] = []
    pieces = (piece for line in lines for piece in re.split(rb"\r(?!\n)", line))
    for index, piece in enumerate(pieces):
        if piece[:1] in (b" ", b"\t") and index:
            continue
        match = OBS_FIELD_RE.match(piece.lstrip(b" \t"))
        if match:
            names.append(match.group(1).decode("latin-1").lower())
    return names


@pytest.mark.fuzz
class TestRefusalCannotBeBypassed:
    """The receiver refuses on these defects. Whenever we read the top-level
    headers differently from rspamd, one of them must be there, or a second
    From could hide from the check."""

    @settings(**FUZZ_SETTINGS)
    @given(lines=st.lists(st.one_of(field_line, junk_line), min_size=1, max_size=8))
    def test_a_different_reading_is_flagged(self, lines):
        raw = b"\r\n".join(lines) + b"\r\n\r\nbody\r\n"
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        defects = set(parsed["_ext"]["defects"])
        ours = [h["name"].lower() for h in parsed["headers"]]
        if ours != _obs_reading(lines):
            # A line that is no field is skipped as rspamd skips it: only a
            # lone CR or a folded first line read otherwise.
            assert defects & {
                "LoneCarriageReturnInHeaderDefect",
                "FirstHeaderLineIsContinuationDefect",
            }, (ours, _obs_reading(lines), sorted(defects))

    @settings(**FUZZ_SETTINGS)
    @given(lines=st.lists(st.one_of(field_line, junk_line), min_size=1, max_size=8))
    def test_unflagged_messages_name_every_repeat(self, lines):
        lines = [b"From: a@x.example", *lines]
        raw = b"\r\n".join(lines) + b"\r\n\r\nbody\r\n"
        parsed = parse_email(raw, extensions=True)
        defects = set(parsed["_ext"]["defects"])
        if defects & MALFORMED_HEADER_SECTION:
            return
        names = _obs_reading(lines)
        # A repeated To is read as one list, so it is not named.
        once_only = {"from", "subject"}
        expected = sorted(n for n in once_only if names.count(n) > 1)
        assert repeated_once_only_headers(parsed) == expected
