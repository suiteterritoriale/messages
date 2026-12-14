"""Tests for the parser-ambiguity defects surfaced in ``_ext.defects``.

Each construct below is one a spam filter, a virus scanner and a mail
client can legitimately resolve differently. We resolve them the way rspamd
does; these markers exist so a consumer running a quarantine or scanning
policy can see that a choice was made at all.

Motivated by "Email Smuggling with Differential Fuzzing of MIME Parsers"
(Andarzian, Meyers & Poll, 2025), which demonstrates payloads smuggled
past filters on exactly these constructs.
"""

import pytest

from jmap_email import compose_email, parse_email


def defects_of(raw: bytes) -> list[str]:
    parsed = parse_email(raw, extensions=True)
    assert parsed is not None
    return (parsed.get("_ext") or {}).get("defects") or []


CLEAN = (
    b"From: a@b.co\n"
    b"Subject: t\n"
    b"MIME-Version: 1.0\n"
    b'Content-Type: multipart/mixed; boundary="----=_x"\n'
    b"\n"
    b"------=_x\n"
    b"Content-Type: text/plain\n"
    b"Content-Transfer-Encoding: 7bit\n"
    b"\n"
    b"hello\n"
    b"------=_x--\n"
)


def test_clean_message_raises_no_ambiguity_defect():
    """The markers must be quiet on well-formed mail, or they're noise."""
    assert defects_of(CLEAN) == []


@pytest.mark.parametrize(
    "encoding",
    [
        pytest.param(b"7bit", id="7bit"),
        pytest.param(b"8bit", id="8bit"),
        pytest.param(b"binary", id="binary"),
        pytest.param(b"base64", id="base64"),
        pytest.param(b"quoted-printable", id="quoted-printable"),
        pytest.param(b"BASE64", id="uppercase"),
        pytest.param(b"  base64  ", id="padded"),
    ],
)
def test_known_transfer_encodings_are_not_flagged(encoding):
    raw = (
        b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
        b"Content-Transfer-Encoding: " + encoding + b"\n\nx\n"
    )
    assert "UnrecognizedTransferEncodingDefect" not in defects_of(raw)


@pytest.mark.parametrize(
    ("second", "expected"),
    [
        # As rspamd: the first that reads, unless a later one is multipart.
        (b'multipart/mixed; boundary="----=_x"', ["second"]),
        (b"image/png", ["------=_x\n\nsecond\n------=_x--\n"]),
        (b"/", ["------=_x\n\nsecond\n------=_x--\n"]),
    ],
)
def test_duplicate_content_type(second, expected):
    """Other readers take the last one, which can turn a flat text body
    into a multipart tree."""
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b"Content-Type: text/plain\n"
        b"Content-Type: " + second + b"\n"
        b"\n------=_x\n\nsecond\n------=_x--\n"
    )
    assert "DuplicateContentTypeDefect" in defects_of(raw)
    parsed = parse_email(raw)
    assert parsed is not None
    assert [v["value"] for v in parsed["bodyValues"].values()] == expected


@pytest.mark.parametrize(
    ("first", "second", "conflicting"),
    [
        (b"Content-Type: text/plain", b"Content-Type: text/plain", False),
        (
            b'Content-Type: text/plain; charset="utf-8"; format=flowed',
            b"Content-Type: TEXT/Plain; format=flowed; charset=utf-8",
            False,
        ),
        (b"Content-Type: /", b"Content-Type: ;", False),
        (b"Content-Type: text/plain", b"Content-Type: text/html", True),
        # RFC 2046 §4.1.2: a charset is read without case.
        (
            b"Content-Type: text/plain; charset=utf-8",
            b"Content-Type: text/plain; charset=UTF-8",
            False,
        ),
        (
            b"Content-Type: text/plain; Name=A.pdf",
            b"Content-Type: text/plain; name=a.pdf",
            True,
        ),
        # The first charset of one, the first of the other: two readings.
        (
            b"Content-Type: text/plain; charset=us-ascii; charset=utf-8",
            b"Content-Type: text/plain; charset=utf-8; charset=us-ascii",
            True,
        ),
        (b"Content-Type: text/plain", b"Content-Type: /", True),
        (
            b"Content-Transfer-Encoding: base64",
            b"Content-Transfer-Encoding:  BASE64 ",
            False,
        ),
        (
            b"Content-Transfer-Encoding: base64",
            b"Content-Transfer-Encoding: 7bit",
            True,
        ),
    ],
)
def test_conflicting_mime_headers(first, second, conflicting):
    """A repeat with another value, which readers may each take
    differently; a repeat of the same value is harmless."""
    raw = b"From: a@b.co\nSubject: t\n" + first + b"\n" + second + b"\n\nx\n"
    defects = defects_of(raw)
    found = {"ConflictingContentTypeDefect", "ConflictingTransferEncodingDefect"}
    assert bool(found & set(defects)) == conflicting


@pytest.mark.parametrize(
    ("params", "conflicting"),
    [
        (b'boundary="x"; boundary=x', False),
        (b'boundary="x"; boundary="y"', True),
        # Two to us and rspamd, one ("x boundary=y") to the stdlib.
        (b"boundary=x boundary=y", True),
        (b"boundary=x boundary=x", False),
        (b"boundary=x; boundary*=utf-8''y", True),
    ],
)
def test_conflicting_boundary_parameters(params, conflicting):
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b"Content-Type: multipart/mixed; " + params + b"\n\n--x\n"
        b"Content-Type: text/plain\n\nfrom-x\n--x--\n"
    )
    defects = defects_of(raw)
    assert "DuplicateBoundaryParameterDefect" in defects
    assert ("ConflictingBoundaryParameterDefect" in defects) == conflicting


def test_duplicate_transfer_encoding():
    """The paper's D3: base64 first, 7bit second smuggled past a filter
    that took the second while the clients took the first."""
    raw = (
        b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
        b"Content-Transfer-Encoding: base64\n"
        b"Content-Transfer-Encoding: 7bit\n\nU01VR0dMRUQ=\n"
    )
    assert "DuplicateTransferEncodingDefect" in defects_of(raw)


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(
            b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding: bas64\n\nU01VR0dMRUQ=\n",
            id="near-miss-token",
        ),
        pytest.param(
            b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding:: base64\n\nU01VR0dMRUQ=\n",
            id="extra-colon",
        ),
        pytest.param(
            b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding: ba(c)se64\n\nU01VR0dMRUQ=\n",
            id="comment-inside",
        ),
    ],
)
def test_unrecognized_transfer_encoding(raw):
    """We leave the body undecoded, as rspamd does. Lenient clients guess
    (ClamAV decodes anything base64-ish, Evolution parses past the extra
    colon), so the payload is visible to them and not to the filter."""
    parsed = parse_email(raw, extensions=True)
    assert "UnrecognizedTransferEncodingDefect" in parsed["_ext"]["defects"]
    assert parsed["bodyValues"][parsed["textBody"][0]["partId"]]["value"] == (
        "U01VR0dMRUQ=\n"
    )


def test_non_empty_preamble():
    """RFC 2046 §5.1.1 says ignore the preamble, and we do. Thunderbird
    and Evolution render it as the message's first line."""
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="----=_x"\n'
        b"\nSMUGGLED\n------=_x\nContent-Type: text/plain\n\nvisible\n------=_x--\n"
    )
    assert "NonEmptyPreambleDefect" in defects_of(raw)
    # And the smuggled text really is absent from the parsed output.
    parsed = parse_email(raw)
    assert parsed is not None
    assert "SMUGGLED" not in str(parsed["textBody"])


def test_whitespace_only_preamble_is_not_flagged():
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b'Content-Type: multipart/mixed; boundary="----=_x"\n'
        b"\n   \n------=_x\nContent-Type: text/plain\n\nvisible\n------=_x--\n"
    )
    assert "NonEmptyPreambleDefect" not in defects_of(raw)


def test_defects_absent_without_extensions():
    """The markers ride on the opt-in extension namespace only."""
    parsed = parse_email(CLEAN)
    assert parsed is not None
    assert "_ext" not in parsed


class TestHeaderAmbiguity:
    """Root-level duplications. RFC 5322 §3.6 caps these at one each."""

    def test_duplicate_from_is_called_out_separately(self):
        """A second ``From`` shows one identity to the filter that
        authenticated the message and another to the human reading it —
        CERT VU#517845, and "Weak Links in Authentication Chains"
        (USENIX 2020), which is already in the defense matrix."""
        raw = (
            b"From: alice@good.co\nFrom: mallory@evil.co\n"
            b"Subject: t\nMIME-Version: 1.0\nContent-Type: text/plain\n\nx\n"
        )
        assert "DuplicateFromDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        "header",
        [b"Subject", b"Date", b"Message-ID", b"To", b"Reply-To", b"References"],
    )
    def test_duplicate_singleton_headers(self, header):
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\nContent-Type: text/plain\n"
            + header
            + b": one\n"
            + header
            + b": two\n\nx\n"
        )
        assert "DuplicateScalarHeaderDefect" in defects_of(raw)

    def test_nested_message_from_is_not_flagged(self):
        """An attached ``message/rfc822`` legitimately carries its own
        ``From``; flagging every forwarded email would be noise."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: message/rfc822\n\n"
            b"From: inner@c.co\nSubject: inner\n\ninner body\n--x--\n"
        )
        assert "DuplicateFromDefect" not in defects_of(raw)


class TestStructuralAmbiguity:
    def test_non_empty_epilogue(self):
        """The preamble's mirror image: RFC 2046 §5.1 says ignore both."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: text/plain\n\nvisible\n--x--\nSMUGGLED\n"
        )
        assert "NonEmptyEpilogueDefect" in defects_of(raw)

    def test_duplicate_boundary_parameter(self):
        """Whichever boundary we honour, the other delimits parts we never
        see (Inbox Invasion, CCS '24)."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"; boundary="y"\n\n--x\n'
            b"Content-Type: text/plain\n\nfrom-x\n--x--\n"
        )
        assert "DuplicateBoundaryParameterDefect" in defects_of(raw)

    def test_missing_mime_version(self):
        """MIME syntax with nothing licensing it: a strict receiver reads
        the body as flat text and never sees the parts."""
        raw = (
            b"From: a@b.co\nSubject: t\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: text/plain\n\nhello\n--x--\n"
        )
        assert "MissingMimeVersionDefect" in defects_of(raw)

    @staticmethod
    def _multipart(boundary: bytes, body: bytes) -> bytes:
        return (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="' + boundary + b'"\n\n' + body
        )

    @pytest.mark.parametrize(
        ("boundary", "body", "defects"),
        [
            # The delimiter lines rspamd takes, and the stdlib does not.
            pytest.param(
                b"Bnd",
                b"--BND\n\nx\n--Bnd--\n",
                ["InexactDelimiterDefect"],
                id="case",
            ),
            pytest.param(
                b"b ",
                b"--b\n\nx\n--b--\n",
                ["InvalidBoundaryDefect", "InexactDelimiterDefect"],
                id="space-ending-the-boundary",
            ),
            # Transport padding, which every reader drops (RFC 2046 §5.1.1).
            pytest.param(b"Bnd", b"--Bnd \t\n\nx\n--Bnd--  \n", [], id="padding"),
            # rspamd goes on to the part after "--a--"; the stdlib stops.
            pytest.param(
                b"a",
                b"--a\n\nx\n--a--\n--a\n\ny\n--a--\n",
                ["DelimiterAfterCloseDefect"],
                id="after-close",
            ),
            pytest.param(b"a" * 70, b"--" + b"a" * 70 + b"\n\nx\n", [], id="70"),
            pytest.param(
                b"a" * 71,
                b"--" + b"a" * 71 + b"\n\nx\n",
                ["InvalidBoundaryDefect"],
                id="71",
            ),
            pytest.param(
                b"a@b", b"--a@b\n\nx\n", ["InvalidBoundaryDefect"], id="not-bchars"
            ),
            pytest.param(
                b"'()+_,-./:=? 9Zz",
                b"--'()+_,-./:=? 9Zz\n\nx\n",
                [],
                id="bchars",
            ),
            # rspamd starts each part at the final "--" of "--a--", and
            # skips that line of the part's header section.
            pytest.param(
                b"a--",
                b"--a--\nContent-Type: text/html\n\nx\n--a----\n",
                [],
                id="boundary-ending-in-dashes",
            ),
            pytest.param(
                b"a",
                b"--a\n--\nContent-Type: text/html\n\nx\n--a--\n",
                ["SkippedHeaderLineDefect"],
                id="dash-line-of-the-sender",
            ),
        ],
    )
    def test_delimiters(self, boundary, body, defects):
        found = defects_of(self._multipart(boundary, body))
        assert [d for d in found if d in self._DELIMITER_DEFECTS] == defects

    @pytest.mark.parametrize(
        ("boundary", "taken"),
        [
            (b"a\tb", b"a b"),
            (b"a\x01b", b"a?b"),
            (b"a\x7fb", b"a?b"),
            (b"=?utf-8?q?a=09b?=", b"a b"),
            (b"a\xffb", b"a\xef\xbf\xbdb"),
        ],
    )
    def test_boundary_as_rspamd_decodes_it(self, boundary, taken):
        """rspamd turns a white space of the boundary into a space, a
        control character into "?" and a byte that is not UTF-8 into
        U+FFFD: the part only the boundary as written delimits is never
        scanned, so it is not shown."""
        raw = self._multipart(
            boundary,
            b"--" + boundary + b"\nContent-Type: text/plain\n\nNOT-SCANNED\n"
            b"--" + taken + b"\nContent-Type: text/plain\n\nscanned\n"
            b"--" + taken + b"--\n",
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        shown = [v["value"] for v in parsed["bodyValues"].values()]
        assert shown == ["scanned"]
        assert "InvalidBoundaryDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        ("boundary", "flagged"),
        [
            (b"=?utf-8?q?a=ZZb?=", True),
            (b"x=?", True),
            (b"a=b?", False),
        ],
    )
    def test_encoded_word_in_boundary(self, boundary, flagged):
        """rspamd reads "=?utf-8?q?a=ZZb?=" as "a?b", the stdlib as
        "a=ZZb"."""
        raw = self._multipart(
            boundary, b"--" + boundary + b"\n\nx\n--" + boundary + b"--\n"
        )
        assert ("EncodedWordInBoundaryDefect" in defects_of(raw)) is flagged

    _DELIMITER_DEFECTS = {
        "InvalidBoundaryDefect",
        "InexactDelimiterDefect",
        "DelimiterAfterCloseDefect",
        "SkippedHeaderLineDefect",
    }

    @pytest.mark.parametrize(
        ("encoding", "defects"),
        [
            # rspamd reads base64 from these, a reader that wants the name
            # shows the body undecoded.
            (b"base64;", ["MalformedTransferEncodingDefect"]),
            (b"base-64", ["MalformedTransferEncodingDefect"]),
            (b"Base64.", ["MalformedTransferEncodingDefect"]),
            # Valid RFC 2045 syntax, but readers that compare the value with
            # the name do not decode.
            (b"base64 (c)", ["MalformedTransferEncodingDefect"]),
            (b"bas64", ["UnrecognizedTransferEncodingDefect"]),
            (b" BASE64 ", []),
            (b"X-UUE", []),
        ],
    )
    def test_transfer_encoding_names(self, encoding, defects):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding:" + encoding + b"\n\naGk=\n"
        )
        assert defects_of(raw) == defects

    @pytest.mark.parametrize(
        ("encoding", "defects"),
        [
            (b"base64", ["InvalidMultipartContentTransferEncodingDefect"]),
            (b"quoted-printable", ["InvalidMultipartContentTransferEncodingDefect"]),
            (b"8bit", []),
            (b"Binary", []),
        ],
    )
    def test_transfer_encoding_of_a_multipart(self, encoding, defects):
        """RFC 2045 §6.4 allows only 7bit, 8bit and binary on a multipart."""
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n'
            b"Content-Transfer-Encoding: " + encoding + b"\n\n"
            b"--x\nContent-Type: text/plain\n\naGk=\n--x--\n"
        )
        assert defects_of(raw) == defects

    def test_the_encoding_taken_is_the_one_checked(self):
        """rspamd takes the first value it knows."""
        raw = (
            b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding: x-junk\n"
            b"Content-Transfer-Encoding: base64;\n"
            b"Content-Transfer-Encoding: base64\n\naGk=\n"
        )
        assert "MalformedTransferEncodingDefect" in defects_of(raw)


class TestAttachmentNameAmbiguity:
    """A part that names itself twice, differently."""

    def _one_part(self, headers: bytes) -> bytes:
        return (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            + headers
            + b"\nAAA\n--x--\n"
        )

    def test_content_type_name_disagrees_with_filename(self):
        raw = self._one_part(
            b'Content-Type: application/octet-stream; name="evil.exe"\n'
            b'Content-Disposition: attachment; filename="safe.txt"\n'
        )
        assert "ConflictingAttachmentNameDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        "disposition,expected",
        [
            (b"filename=\"safe.txt\"; filename*=UTF-8''evil.exe", "safe.txt"),
            (b"filename*=UTF-8''safe.txt; filename=\"evil.exe\"", "safe.txt"),
            (b"filename*0=sa; filename*1=fe.txt; filename=evil.exe", "safe.txt"),
            (
                b"filename=safe.txt; filename*0*=UTF-8''ev; filename*1=il.exe",
                "safe.txt",
            ),
            (b"filename=safe.txt; filename=evil.exe", "safe.txt"),
            (b"filename*=UTF-8''s%C3%BBr.txt", "sûr.txt"),
        ],
    )
    def test_first_filename_wins(self, disposition, expected):
        """rspamd takes the first of ``filename`` and ``filename*``, so the
        name we show is the one it checked."""
        raw = self._one_part(
            b"Content-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; " + disposition + b"\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert [a["name"] for a in parsed["attachments"]] == [expected]

    def test_agreeing_names_are_not_flagged(self):
        raw = self._one_part(
            b'Content-Type: application/pdf; name="r.pdf"\n'
            b'Content-Disposition: attachment; filename="r.pdf"\n'
        )
        assert "ConflictingAttachmentNameDefect" not in defects_of(raw)

    @pytest.mark.parametrize(
        "headers",
        [
            # Thunderbird's default (mail.strictly_mime.parm_folding = 1).
            b'Content-Type: application/pdf; name="=?UTF-8?Q?r=C3=A9sum=C3=A9.pdf?="\n'
            b"Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf\n",
            b'Content-Type: application/pdf; name="=?UTF-8?B?csOpc3Vtw6kucGRm?="\n'
            b"Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf\n",
            b'Content-Type: application/pdf; name="=?utf-8?Q?resume.pdf?="\n'
            b'Content-Disposition: attachment; filename="resume.pdf"\n',
        ],
    )
    def test_names_are_compared_decoded(self, headers):
        defects = defects_of(self._one_part(headers))
        assert "ConflictingAttachmentNameDefect" not in defects
        assert "ConflictingAttachmentExtensionDefect" not in defects

    @pytest.mark.parametrize(
        "headers",
        [
            b'Content-Type: application/octet-stream; name="=?utf-8?B?c2FmZS5wZGY=?="\n'
            b"Content-Disposition: attachment;"
            b' filename="=?utf-8?B?ZGFuZ2VyLmV4ZQ==?="\n',
            b"Content-Type: application/octet-stream; name=r.pdf; name=r.exe\n",
            # Two to us and rspamd, one ("r.pdf name=r.exe") to the stdlib.
            b"Content-Type: application/octet-stream; name=r.pdf name=r.exe\n",
            b"Content-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename=r.pdf\n"
            b"Content-Disposition: attachment; filename=r.exe\n",
        ],
    )
    def test_every_name_is_compared(self, headers):
        assert "ConflictingAttachmentExtensionDefect" in defects_of(
            self._one_part(headers)
        )

    def test_unreadable_second_disposition_keeps_the_names_read(self):
        """An RFC 2231 section number past the int digit limit makes the
        stdlib's parameter accessors raise."""
        raw = self._one_part(
            b"Content-Type: application/octet-stream; name=r.pdf\n"
            b"Content-Disposition: attachment; filename=r.exe\n"
            b"Content-Disposition: attachment; filename*" + b"9" * 5000 + b"=x\n"
        )
        assert "ConflictingAttachmentExtensionDefect" in defects_of(raw)

    def test_names_after_an_unreadable_disposition_are_read(self):
        raw = self._one_part(
            b"Content-Type: application/octet-stream; name=r.pdf\n"
            b"Content-Disposition: attachment; filename*" + b"9" * 5000 + b"=x\n"
            b"Content-Disposition: attachment; filename=r.exe\n"
        )
        assert "ConflictingAttachmentExtensionDefect" in defects_of(raw)


class TestBodiesAreShownAsRspamdDecodesThem:
    """The stdlib decoders differ from rspamd's on damaged input, and the
    user was shown text rspamd scanned otherwise: a base64 body it could
    not decode as it was, readable, while rspamd scanned it decoded, as
    garbage; a word cut by "=" CR and junk, joined; uuencode rspamd gives
    up on, decoded."""

    @pytest.mark.parametrize(
        ("encoding", "payload", "expected", "defects"),
        [
            # As ``rspamd_util.decode_base64`` gives them.
            pytest.param(
                b"base64",
                b"aGk=\nhello world",
                b"hi!zYh\xc2\x8a\xe5",
                ["InvalidBase64Defect"],
                id="text-after-pad",
            ),
            pytest.param(b"base64", b"x", b"", ["InvalidBase64Defect"], id="one-char"),
            pytest.param(
                b"base64",
                b"U01VR0!!dMRUQ=",
                b"SMUGGLED",
                ["InvalidBase64Defect"],
                id="bad-chars",
            ),
            pytest.param(
                b"base64",
                b"U01VR0dMRUQ",
                b"SMUGGLED",
                ["InvalidBase64Defect"],
                id="no-padding",
            ),
            pytest.param(
                b"base64",
                b"U01V\r\n R0dM\tRUQ=\r\n",
                b"SMUGGLED",
                [],
                id="white-space",
            ),
            # As rspamd scans them (``rspamadm mime dump``).
            pytest.param(
                b"quoted-printable",
                b"via=\rJUNK\ngra",
                b"viaJUNK\ngra\n",
                ["InvalidQuotedPrintableDefect"],
                id="qp-cr",
            ),
            pytest.param(
                b"quoted-printable",
                b"a==41",
                b"a==41\n",
                ["InvalidQuotedPrintableDefect"],
                id="qp-pair",
            ),
            pytest.param(
                b"quoted-printable",
                b"a=3d=\r\nb=\nc",
                b"a=bc\n",
                [],
                id="qp",
            ),
            pytest.param(
                b"x-uuencode",
                b"begin 644 a.txt\n(4TU51T=,140 \n`\nend",
                b"SMUGGLED",
                [],
                id="uu",
            ),
            # With no "`" line, rspamd reads "end" as data, and gives up.
            pytest.param(
                b"x-uuencode",
                b"begin 644 a.txt\n(4TU51T=,140 \nend",
                b"begin 644 a.txt\n(4TU51T=,140 \nend\n",
                [],
                id="uu-no-last-line",
            ),
        ],
    )
    def test_body(self, encoding, payload, expected, defects):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: application/octet-stream\n"
            b"Content-Transfer-Encoding: " + encoding + b"\n\n" + payload + b"\n"
        )
        from jmap_email.parser import _decoded_part_body, _read_message

        assert _decoded_part_body(_read_message(raw)[0]) == expected
        assert defects_of(raw) == defects

    @pytest.mark.parametrize(
        ("payload", "defects"),
        [
            # The "=" of a soft break before the delimiter's line break.
            (b"a=", ["InvalidQuotedPrintableDefect"]),
            (b"a= ", ["InvalidQuotedPrintableDefect"]),
            (b"a=4", ["InvalidQuotedPrintableDefect"]),
            (b"a=41", []),
        ],
    )
    def test_quoted_printable_ending_the_part(self, payload, defects):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="b"\n\n--b\n'
            b"Content-Transfer-Encoding: quoted-printable\n\n" + payload + b"\n--b--\n"
        )
        assert defects_of(raw) == defects


@pytest.mark.parametrize(
    "charset", ["unicode_escape", "Raw-Unicode-Escape", "punycode", "idna", "charmap"]
)
class TestCharsetsThatAreNoCharacterSet:
    """Python decodes ``\\x76`` as "v" under ``unicode_escape``; rspamd does
    not know these names and scans the bytes as they are (checked with
    ``rspamadm mime dump``). They read as UTF-8."""

    def test_subject(self, charset):
        raw = b"From: a@b.co\r\nSubject: =?%s?q?\\x76\\x69agra?=\r\n\r\nx\r\n" % (
            charset.encode()
        )
        assert parse_email(raw)["subject"] == "\\x76\\x69agra"

    def test_body(self, charset):
        raw = (
            b"From: a@b.co\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=%s\r\n\r\n\\x76\\x69agra"
            % charset.encode()
        )
        body = parse_email(raw)["bodyValues"]["1"]
        assert body == {
            "value": "\\x76\\x69agra",
            "isEncodingProblem": True,
            "isTruncated": False,
        }

    @pytest.mark.parametrize(
        "head",
        [
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment; filename*=%s''a%%5Cx2eexe",
            b"Content-Type: application/octet-stream; name*=%s''a%%5Cx2eexe",
        ],
    )
    def test_name(self, charset, head):
        raw = (
            b"From: a@b.co\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n"
            + head % charset.encode()
            + b"\r\n\r\nMZ\r\n--z--\r\n"
        )
        assert parse_email(raw)["attachments"][0]["name"] != "a.exe"


@pytest.mark.parametrize(
    ("charset", "name"), [("utf-8", "docu%C3%A9.pdf"), ("iso-8859-1", "docu%E9.pdf")]
)
def test_rfc2231_names_are_decoded_with_their_charset(charset, name):
    raw = (
        b"From: a@b.co\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=z\r\n\r\n--z\r\n"
        b"Content-Type: application/octet-stream; name*=%s''%s"
        b"\r\n\r\nMZ\r\n--z--\r\n" % (charset.encode(), name.encode())
    )
    assert parse_email(raw)["attachments"][0]["name"] == "docué.pdf"


class TestIetfDraftAnomalyClasses:
    """The classes named by draft-chen-email-mime-ambiguity-defense.

    That draft enumerates the constructs an ingress filter should treat
    as ambiguous rather than resolve silently. These are the ones the
    stdlib does not already flag for us.
    """

    def test_control_char_in_mime_header(self):
        """A NUL in a filename is read three ways: stripped (us),
        truncated at the NUL, or kept. Same part, three names."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: application/octet-stream\n"
            b'Content-Disposition: attachment; filename="report.pdf\x00.exe"\n'
            b"\nAAA\n--x--\n"
        )
        assert "ControlCharInHeaderDefect" in defects_of(raw)
        assert "NulInHeaderDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            (b"Content-Type: text/plain\x01", ["ControlCharInHeaderDefect"]),
            (
                b"Content-Type: text/plain\x00",
                ["ControlCharInHeaderDefect", "NulInHeaderDefect"],
            ),
            # Skipped as no field: a reader that drops the NUL reads one.
            (
                b"Content-Transfer-Encoding\x00: base64",
                ["NulInHeaderDefect", "SkippedHeaderLineDefect"],
            ),
            (b" \x00", ["NulInHeaderDefect", "SkippedHeaderLineDefect"]),
            # Not a MIME header.
            (b"X-Note: a\x00b", []),
        ],
    )
    def test_nul_in_part_header(self, header, expected):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            + header
            + b"\n\nAAA\n--x--\n"
        )
        watched = {
            "ControlCharInHeaderDefect",
            "NulInHeaderDefect",
            "SkippedHeaderLineDefect",
        }
        assert sorted(set(defects_of(raw)) & watched) == expected

    def test_nul_in_top_level_mime_header(self):
        raw = b"From: a@b.co\nSubject: t\nContent-Type: text/plain\x00x\n\nhi\n"
        assert "NulInHeaderDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        ("headers", "body", "shown", "html"),
        [
            pytest.param(
                b"Content-Type: text/plain\nContent-Transfer-Encoding: base\x0064\n",
                b"aGk=\n",
                ["hi"],
                False,
                id="encoding",
            ),
            pytest.param(
                b"Content-Type: te\x00xt/ht\x00ml\n", b"x\n", ["x\n"], True, id="type"
            ),
            pytest.param(
                b'MIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="a\x00b"\n',
                b"--a\x00b\n\nNOT-SCANNED\n--ab\n\nscanned\n--ab--\n",
                ["scanned"],
                False,
                id="boundary",
            ),
        ],
    )
    def test_nul_is_dropped_as_rspamd_drops_it(self, headers, body, shown, html):
        """rspamd drops a NUL from a header value before reading it."""
        parsed = parse_email(b"From: a@b.co\n" + headers + b"\n" + body)
        assert parsed is not None
        assert [v["value"] for v in parsed["bodyValues"].values()] == shown
        assert (parsed["textBody"][0]["type"] == "text/html") is html

    @pytest.mark.parametrize(
        "content_type",
        [
            pytest.param(b'multipart/mixed; boundary=""', id="empty"),
            pytest.param(b"multipart/mixed", id="absent"),
        ],
    )
    def test_empty_or_missing_boundary(self, content_type):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\nContent-Type: "
            + content_type
            + b"\n\n--x\nContent-Type: text/plain\n\nhi\n--x--\n"
        )
        assert "NoBoundaryInMultipartDefect" in defects_of(raw)
        assert "UnreadableBoundaryDefect" not in defects_of(raw)

    @pytest.mark.parametrize(
        "params",
        [
            pytest.param(b"boundary*=utf-8''x%4", id="bad-escape"),
            pytest.param(b"boundary*1=x", id="no-first-piece"),
        ],
    )
    def test_unreadable_rfc2231_boundary(self, params):
        """rspamd splits at what these values hold, we at the first
        delimiter line."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; " + params + b"\n\n"
            b"--y\nContent-Type: text/plain\n\nhi\n--y--\n"
        )
        assert "UnreadableBoundaryDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        ("params", "flagged"),
        [
            pytest.param(b"boundary*0=y", True, id="one-piece"),
            pytest.param(b"boundary*0=a; boundary*1=b", True, id="two-pieces"),
            pytest.param(b"boundary*0*=utf-8''y", True, id="encoded-piece"),
            pytest.param(b"boundary*=utf-8''y", False, id="extended-value"),
            pytest.param(b"boundary=y", False, id="plain"),
            pytest.param(b"boundary=y; name*0=z", False, id="other-parameter"),
        ],
    )
    def test_boundary_continuation(self, params, flagged):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; " + params + b"\n\n"
            b"--y\nContent-Type: text/plain\n\nhi\n--y--\n"
        )
        assert ("BoundaryContinuationDefect" in defects_of(raw)) is flagged

    def test_encoded_word_boundary_is_decoded(self):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="=?utf-8?q?y?="\n\n'
            b"--x\nContent-Type: text/plain\n\nnot this\n--x--\n"
            b"--y\nContent-Type: text/plain\n\nthis\n--y--\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert [v["value"] for v in parsed["bodyValues"].values()] == ["this"]

    def test_encoded_word_in_parameter(self):
        """RFC 2231 is the mechanism for non-ASCII parameters; RFC 2047
        encoded-words are not permitted there. We decode them, so a
        scanner that doesn't sees a different filename than the user."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: application/pdf\n"
            b'Content-Disposition: attachment; filename="=?utf-8?B?ZXZpbC5leGU=?="\n'
            b"\nAAA\n--x--\n"
        )
        assert "EncodedWordInParameterDefect" in defects_of(raw)
        parsed = parse_email(raw)
        assert parsed is not None
        assert [a["name"] for a in parsed["attachments"]] == ["evil.exe"]

    def test_rfc2231_parameter_is_not_flagged(self):
        """The correct mechanism must not trip the marker."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: application/pdf\n"
            b"Content-Disposition: attachment; filename*=UTF-8''r%C3%A9sum%C3%A9.pdf\n"
            b"\nAAA\n--x--\n"
        )
        assert "EncodedWordInParameterDefect" not in defects_of(raw)


class TestOpaqueAndAmbiguousPartMarkers:
    """Markers for parts we hand over without looking inside, and for the
    one fold that changes an attachment's name.

    Motivated by *Inbox Invasion* (CCS '24) and the nested-RFC822 /
    CRLF-filename technique reported in the wild: the payload is placed
    where the reader's parser finds it and the scanner's does not.
    """

    @staticmethod
    def _wrap(part_headers: bytes, body: bytes = b"MZ") -> bytes:
        return (
            b"From: o@x.co\r\nTo: a@b.co\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=B\r\n\r\n--B\r\n"
            + part_headers
            + b"\r\n\r\n"
            + body
            + b"\r\n--B--\r\n"
        )

    @staticmethod
    def _defects(raw: bytes) -> set[str]:
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        return set((parsed.get("_ext") or {}).get("defects") or [])

    def test_fold_inside_a_quoted_filename_is_flagged(self):
        """``filename="pay<CRLF> load.exe"`` is read three ways: we unfold
        to ``pay load.exe`` per RFC 5322 §2.2.3, a parser dropping the
        whole fold sees ``payload.exe``, one truncating at CR sees
        ``pay``. Legal syntax, three names, one attachment."""
        raw = self._wrap(
            b"Content-Type: application/octet-stream\r\n"
            b'Content-Disposition: attachment; filename="pay\r\n load.exe"'
        )
        assert "FoldInQuotedParameterDefect" in self._defects(raw)
        parsed = parse_email(raw)
        assert parsed["attachments"][0]["name"] == "pay load.exe"

    def test_ordinary_folding_between_parameters_is_not_flagged(self):
        """Folding is how long headers are written; only folding *inside*
        the quotes is ambiguous. Flagging both would be noise."""
        raw = self._wrap(
            b"Content-Type: application/octet-stream\r\n"
            b"Content-Disposition: attachment;\r\n"
            b' filename="report.pdf"'
        )
        assert "FoldInQuotedParameterDefect" not in self._defects(raw)

    def test_message_partial_is_flagged(self):
        """RFC 2046 §5.2.2 splits one message across several, so the
        payload exists only after a reassembly a per-message scanner
        never performs."""
        raw = (
            b"From: o@x.co\r\nTo: a@b.co\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: message/partial; id="x@y"; number=1; total=2\r\n\r\n'
            b"From: inner@x.co\r\nSubject: half\r\n\r\nfragment\r\n"
        )
        assert "PartialMessageDefect" in self._defects(raw)

    def test_message_external_body_is_flagged(self):
        """The content is fetched from elsewhere, so it is not in this
        message for anyone to scan."""
        raw = self._wrap(
            b"Content-Type: message/external-body; access-type=URL;"
            b' URL="http://evil.co/p.exe"',
            body=b"Content-Type: application/octet-stream\r\n\r\n",
        )
        assert "ExternalBodyDefect" in self._defects(raw)

    def test_nested_rfc822_is_deliberately_not_flagged(self):
        """The documented scope boundary: a marker here would fire on
        every forwarded message, so it would be noise rather than signal.
        Pinned so the decision is visible rather than accidental — the
        nested payload is still reachable by re-parsing ``content``."""
        inner = b"From: i@x.co\r\nSubject: inner\r\n\r\nbody\r\n"
        raw = self._wrap(
            b"Content-Type: message/rfc822\r\nContent-Disposition: attachment",
            body=inner,
        )
        defects = self._defects(raw)
        assert "PartialMessageDefect" not in defects
        assert "ExternalBodyDefect" not in defects
        # And the bytes are still there to recurse into.
        parsed = parse_email(raw)
        nested = parsed["attachments"][0]
        assert nested["type"] == "message/rfc822"
        assert parse_email(nested["content"])["subject"] == "inner"

    def test_ordinary_attachment_raises_no_marker(self):
        """The markers are only worth anything if normal mail is clean."""
        raw = self._wrap(
            b"Content-Type: application/pdf\r\n"
            b'Content-Disposition: attachment; filename="report.pdf"'
        )
        assert self._defects(raw) == set()


class TestStdlibEmailCveRegressions:
    """Behaviour we inherit from CPython, pinned because the version floor
    exists precisely to carry ``email`` fixes — a downgrade or a vendored
    stdlib would reintroduce these silently."""

    def test_cve_2025_1795_address_list_folding_keeps_its_commas(self):
        """A comma separator landing on a folded, unicode-encoded line was
        itself RFC 2047-encoded, so receivers merged or split recipients.
        The invariant is arithmetic: what goes in comes out."""
        recipients = [
            {
                "name": f"Zoé Ünicode Nom Très Long Numéro {i}",
                "email": f"r{i}@example.com",
            }
            for i in range(8)
        ]
        raw = compose_email(
            {
                "from": [{"name": "Émetteur", "email": "s@e.co"}],
                "to": recipients,
                "subject": "sujet",
                "sentAt": "2026-01-01T00:00:00+00:00",
                "textBody": [{"content": "b"}],
            }
        )
        # The header must actually fold, or the test proves nothing.
        to_header = raw.decode().split("\r\nTo: ")[1].split("\r\nSubject")[0]
        assert "\r\n" in to_header
        recovered = parse_email(raw).get("to") or []
        assert [a["email"] for a in recovered] == [r["email"] for r in recipients]

    @pytest.mark.parametrize(
        "payload",
        [
            pytest.param("evil\r\nBcc: x@y.co", id="crlf"),
            pytest.param("evil\nBcc: x@y.co", id="lf"),
            pytest.param("evil\rBcc: x@y.co", id="cr"),
        ],
    )
    def test_cve_2024_6923_newline_in_header_cannot_inject(self, payload):
        """The stdlib failed to quote newlines in header values. We strip
        them before they reach the header machinery, so neither layer
        alone is load-bearing."""
        raw = compose_email(
            {
                "from": [{"name": payload, "email": "s@e.co"}],
                "to": [{"name": None, "email": "a@b.co"}],
                "subject": payload,
                "sentAt": "2026-01-01T00:00:00+00:00",
                "textBody": [{"content": "b"}],
            }
        )
        names = {h["name"].lower() for h in (parse_email(raw).get("headers") or [])}
        assert "bcc" not in names


class TestDefectCollectionSurvivesBrokenAccessors:
    """A damaged header block must not cost the *other* markers.

    ``get_params()`` can raise on sufficiently broken input. Returning at
    that point would mean the most damaged messages — the ones a
    quarantine policy most wants flagged — come back with the fewest
    markers, which is exactly backwards.
    """

    @staticmethod
    def _raising_part(monkeypatch, real):
        def boom(*_a, **_k):
            raise ValueError("damaged header block")

        monkeypatch.setattr(type(real), "get_params", boom, raising=False)
        return real

    def test_later_markers_still_fire_when_get_params_raises(self, monkeypatch):
        from jmap_email.parser import _collect_ambiguity_defects, _read_message

        raw = (
            b'Content-Type: message/partial; id="x@y"; number=1; total=2\r\n'
            b"Content-Transfer-Encoding: bas64\r\n\r\nbody\r\n"
        )
        part = _read_message(raw)[0]
        self._raising_part(monkeypatch, part)

        defects: list[str] = []
        _collect_ambiguity_defects(part, defects)

        # Both of these are read from sources other than get_params(), so
        # they must survive its failure.
        assert "UnrecognizedTransferEncodingDefect" in defects
        assert "PartialMessageDefect" in defects
