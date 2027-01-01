"""Tests for the parser-ambiguity defects surfaced in ``_ext.defects``.

Each construct below is one that parsers resolve differently ("Third-party
parsers" in the README). We show less where they do (a part unnamed,
of unknown type or not shown, a body undecoded); these markers exist so a
consumer with a refusal or quarantine policy can see it.

Motivated by "Email Smuggling with Differential Fuzzing of MIME Parsers"
(Andarzian, Meyers & Poll, 2025), which demonstrates payloads smuggled
past filters on exactly these constructs.
"""

import base64

import pytest

from jmap_email import ParseOptions, compose_email, parse_email
from jmap_email import parser as parser_module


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
    "second", [b'multipart/mixed; boundary="----=_x"', b"image/png", b"/"]
)
def test_duplicate_content_type(second):
    """Readers take the first or the last one, which can turn a flat text
    body into a multipart tree: the body is an attachment of unknown
    type."""
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b"Content-Type: text/plain\n"
        b"Content-Type: " + second + b"\n"
        b"\n------=_x\n\nsecond\n------=_x--\n"
    )
    assert "DuplicateContentTypeDefect" in defects_of(raw)
    parsed = parse_email(raw)
    assert parsed is not None
    assert parsed["bodyValues"] == {}
    assert [a["type"] for a in parsed["attachments"]] == ["application/octet-stream"]


def test_a_repeated_content_type_is_read():
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b'Content-Type: text/plain; charset="utf-8"\n'
        b"Content-Type: TEXT/plain; charset=UTF-8\n"
        b"\nbody\n"
    )
    parsed = parse_email(raw)
    assert parsed is not None
    assert [v["value"] for v in parsed["bodyValues"].values()] == ["body\n"]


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
        # Neither is read here, and readers may each read one.
        (
            b"Content-Type: multipart/mixed; boundary=B (x)",
            b"Content-Type: text/plain (y)",
            True,
        ),
        (b"Content-Type: text/plain (y)", b"Content-Type: text/plain  (y)", False),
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
    # Refused for the conflict, not a boundary readers read otherwise.
    assert "InvalidBoundaryDefect" not in defects
    parsed = parse_email(raw)
    assert parsed is not None
    shown = [v["value"] for v in parsed["bodyValues"].values()]
    assert shown == ([] if conflicting else ["from-x"])


def test_parameters_without_semicolons_are_no_content_type():
    """``x boundary=y`` to the stdlib, two boundaries to others."""
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b"Content-Type: multipart/mixed; boundary=x boundary=y\n\n--x\n"
        b"Content-Type: text/plain\n\nfrom-x\n--x--\n"
    )
    assert "MalformedContentTypeDefect" in defects_of(raw)
    parsed = parse_email(raw)
    assert parsed is not None
    assert parsed["bodyValues"] == {}
    assert [(a["type"], a["content"]) for a in parsed["attachments"]] == [
        ("application/octet-stream", b"")
    ]


@pytest.mark.parametrize(
    ("content_type", "content"),
    [
        # rspamd splits it and scans its parts, decoded: the base64 below
        # is garbage to it, a file in the multipart as sent.
        (b"multipart/mixed (c); boundary=x", b""),
        (b"Multipart/Mixed; boundary=x boundary=y", b""),
        # rspamd reads its body as we do.
        (
            b"text/html;;;",
            b"--x\nContent-Transfer-Encoding: base64\n\nPK\x03\x04\n--x--\n",
        ),
    ],
)
def test_a_content_type_that_does_not_read(content_type, content):
    raw = (
        b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
        b"Content-Type: " + content_type + b"\n\n"
        b"--x\nContent-Transfer-Encoding: base64\n\nPK\x03\x04\n--x--\n"
    )
    parsed = parse_email(raw, extensions=True)
    assert parsed is not None
    assert "MalformedContentTypeDefect" in parsed["_ext"]["defects"]
    assert [(a["type"], a["content"]) for a in parsed["attachments"]] == [
        ("application/octet-stream", content)
    ]


def test_duplicate_transfer_encoding():
    """The paper's D3: base64 first, 7bit second smuggled past a program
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
    """Readers guess at these (ClamAV decodes anything base64-ish, Evolution
    parses past the extra colon, rspamd reads "base64;" as base64): the body
    is not shown."""
    parsed = parse_email(raw, extensions=True)
    assert "UnrecognizedTransferEncodingDefect" in parsed["_ext"]["defects"]
    assert parsed["bodyValues"][parsed["textBody"][0]["partId"]] == {
        "value": "",
        "isEncodingProblem": True,
        "isTruncated": False,
    }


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
        """A second ``From`` shows one identity to the program that
        authenticated the message and another to the human reading it —
        CERT VU#517845, and "Weak Links in Authentication Chains"
        (USENIX 2020), which is already in the defense matrix."""
        raw = (
            b"From: alice@good.co\nFrom: mallory@evil.co\n"
            b"Subject: t\nMIME-Version: 1.0\nContent-Type: text/plain\n\nx\n"
        )
        assert "DuplicateFromDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        ("header", "defect"),
        [
            (b"Subject", True),
            (b"Date", True),
            (b"Message-ID", True),
            (b"References", True),
            (b"Sender", True),
            # Read as one list.
            (b"To", False),
            (b"Cc", False),
            (b"Bcc", False),
            # ``ConflictingReplyToDefect`` when they differ.
            (b"Reply-To", False),
        ],
    )
    def test_duplicate_singleton_headers(self, header, defect):
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\nContent-Type: text/plain\n"
            + header
            + b": one@x.test\n"
            + header
            + b": two@x.test\n\nx\n"
        )
        assert ("DuplicateScalarHeaderDefect" in defects_of(raw)) is defect

    @pytest.mark.parametrize(
        ("fields", "reply_to", "conflicting"),
        [
            # ezmlm: the list's, then the author's.
            (b"Reply-To: list@x.test\nReply-To: me@y.test\n", [], True),
            # Another name is another reading.
            (b"Reply-To: a@x.test\nReply-To: A <a@x.test>\n", [], True),
            (b"Reply-To: a@x.test, b@y.test\nReply-To: b@y.test, a@x.test\n", [], True),
            (b"Reply-To: a@x.test\nReply-To: a@x.test\n", ["a@x.test"], False),
            (
                b"Reply-To: a@x.test\nReply-To: a@x.test\nReply-To: a@x.test\n",
                ["a@x.test"],
                False,
            ),
            (b"Reply-To: a@x.test, b@y.test\n", ["a@x.test", "b@y.test"], False),
        ],
    )
    def test_reply_to_fields_are_shown_only_when_they_agree(
        self, fields, reply_to, conflicting
    ):
        """rspamd reads the first, other readers may take another: none is
        shown, and a reply goes to the sender."""
        raw = b"From: a@b.co\n" + fields + b"Subject: s\n\nx\n"
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        assert [a["email"] for a in parsed["replyTo"]] == reply_to
        assert ("ConflictingReplyToDefect" in parsed["_ext"]["defects"]) is conflicting

    @pytest.mark.parametrize(
        "sender",
        [
            b"Bank <ceo@bank .test>",
            b"ceo@bank.\ttest",
            b"ceo@bank\n .test",
            b"ceo@bank(c).test",
            b"ceo@\x0bbank.test",
            b"ceo@bank\xc2\xa0.test",
            b"ceo@bank\xe2\x80\xa8.test",
            b"<ceo@b\xe4nk.test>",
            b"ceo@bank\xe2\x80\x8b.test",
            b"ceo@\xef\xbd\x82ank.test",
            # Not NFC: the Kelvin, Angstrom and Ohm signs.
            b"ceo@ban\xe2\x84\xaa.test",
            b"ceo@b\xe2\x84\xabnk.test",
            b"ceo@\xe2\x84\xa6bank.test",
            b"ceo@bank.test.",
            b"<@relay.test:ceo@bank.test>",
            b"a@x.test, ceo@bank .test",
            b"<x;ceo@bank.test;",
            b"<x,ceo@bank.test,>",
            b"x <;ceo@bank.test; y",
            b"<] , ceo@bank.test ,y@evil.test",
            b'<"x", ceo@bank.test, "y"@evil.test>',
            b'[,"<>]<>; <ceo@bank.test>,"<',
            # rspamd reads evil.test.
            b'x@":"C<O" <x@evil.test>"@,<ceo@bank.test>',
            b'C<O" <x@evil.test>"@,<ceo@bank.test>',
        ],
    )
    def test_a_from_domain_not_in_its_current_form(self, sender):
        """rspamd checks DMARC on ``bank .test``, which cannot fail, where
        the reader is shown ``bank.test`` (obsolete syntax, RFC 5322 §4.4).
        A byte that is no UTF-8 leaves no domain to check. IDNA maps
        ``bank\\u200b.test`` and ``ｂank.test`` to ``bank.test``."""
        raw = b"From: " + sender + b"\nSubject: t\n\nx\n"
        assert "MalformedFromAddressDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        "sender",
        [
            b"ceo@bank.test (CEO)",
            b"ceo @ bank.test",
            b"< ceo@bank.test >",
            b"Ren\xe9 <ren@x.test>",
            b"ren@x.test (Ren\xe9)",
            b'"john doe"@bank.test',
            b"ceo.@bank.test",
            b"ceo\xe9@bank.test",
            b"<ceo@b\xc3\xa4nk.test>",
            b"<ceo@B\xc3\x84NK.test>",
            b"<ceo@fa\xc3\x9f.test>",
            b"<ceo@xn--bnk-qla.test>",
            b"ceo@[192.0.2.1]",
            b"undisclosed-recipients:;",
            b"a@x.test (",
            b"a@x.test, b@y.test",
            b'"<a@x.test;" <b@y.test>',
            b'<"a@x.test;"@y.test>',
            b'<"a@x.test>b"@y.test>',
            b'<"a\\"b" c"@y.test>',
            b"ceo@bank.test (a\\) b)",
        ],
    )
    def test_a_from_domain_in_its_current_form(self, sender):
        raw = b"From: " + sender + b"\nSubject: t\n\nx\n"
        assert "MalformedFromAddressDefect" not in defects_of(raw)

    @pytest.mark.parametrize(
        "sender",
        [
            b"ceo@bank.test, x@evil.test",
            b"ceo@bank.test; x@evil.test",
            b"grp: ceo@bank.test, x@evil.test;",
            b"ceo@bank.test, <>",
            b"ceo@bank.test, <x>",
            b"ceo@bank.test, x@",
            b"ceo@bank.test, c<d",
            b"John <ceo@bank.test> <x@evil.test>",
            b"<ceo@bank.test><x@evil.test>",
            b"Me <ceo@bank.test> (x) <x@evil.test>",
            b"x <> <>",
            b'ceo@bank.test, "x <y@evil.test>',
            b'<ceo@bank.test>; "\\" <y@evil.test> z',
            b'CEO <ceo@bank.test>, x "<y@evil.test>, "z"',
            b'"<" <ceo@bank.test>, "@',
            b"ceo@bank.test, \\(<y@evil.test>)",
            b'"C<O" <ceo@bank.test>, "@" x',
            b"<ceo@bank.test> x@evil.test",
        ],
    )
    def test_a_from_read_as_two_addresses(self, sender):
        """rspamd 4.3.4 reads two addresses in each, and checks no DMARC."""
        raw = b"From: " + sender + b"\nSubject: t\n\nx\n"
        assert "MultipleFromAddressesDefect" in defects_of(raw)

    @pytest.mark.parametrize(
        "sender",
        [
            b"ceo@bank.test",
            b"ceo@bank.test, garbage",
            b"Doe, John <ceo@bank.test>",
            b'"Doe, John" <ceo@bank.test>',
            b"ceo@bank.test (a, b)",
            b"ceo@bank.test, undisclosed:;",
            b"ceo@bank.test,,",
            b'ceo@bank.test, "x"',
            b'ceo@bank.test, "c@d"',
            b"ceo@bank.test, (c@d)",
            b"ceo@bank.test, c>d",
            b"ceo@bank.test, [x]",
            b"a@x.test <ceo@bank.test>",
            b"John <ceo@bank.test> trailing",
            b"a < b <ceo@bank.test>",
            b'"a <b@c>" <ceo@bank.test>',
            b'ceo@bank.test, "x y@evil.test',
            b"ceo@bank.test, (x <y@evil.test>",
            b"ceo@bank.test, \\\\(<y@evil.test>)",
            b'"C<O" <ceo@bank.test>, "x',
        ],
    )
    def test_a_from_read_as_one_address(self, sender):
        """rspamd 4.3.4 reads one address in each."""
        raw = b"From: " + sender + b"\nSubject: t\n\nx\n"
        assert "MultipleFromAddressesDefect" not in defects_of(raw)

    def test_a_domain_idna_cannot_read_back_is_malformed(self, monkeypatch):
        """No input found reaches it: ``idna`` reads back what it wrote."""

        def refuse(_label):
            raise parser_module.idna.IDNAError("refused")

        monkeypatch.setattr(parser_module.idna, "decode", refuse)
        raw = b"From: <ceo@b\xc3\xa4nk.test>\nSubject: t\n\nx\n"
        assert "MalformedFromAddressDefect" in defects_of(raw)

    def test_only_the_from_domain_is_checked(self):
        raw = b"From: a@x.test\nTo: ceo@bank .test\nSender: b@y .test\n\nx\n"
        assert "MalformedFromAddressDefect" not in defects_of(raw)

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
            # Lines a lenient reader takes as delimiters, and we do not.
            pytest.param(
                b"Bnd",
                b"--BND\n\nx\n--Bnd--\n",
                ["AmbiguousDelimiterDefect"],
                id="case",
            ),
            pytest.param(
                b"a",
                b"--a\n\nx\n--a--\n--a\n\ny\n--a--\n",
                ["AmbiguousDelimiterDefect"],
                id="after-close",
            ),
            # Foxmail's "…=----": alone, rspamd 4.3.4 splits it as we do.
            pytest.param(
                b"a--",
                b"--a--\nContent-Type: text/html\n\nx\n--a----\n",
                [],
                id="boundary-ending-in-dashes",
            ),
            # A delimiter line of "a--" closes "a": rspamd shows the inner
            # header section as text.
            pytest.param(
                b"a",
                b"--a\nContent-Type: multipart/mixed; boundary=a--\n\n"
                b"--a--\n\ninner\n--a----\n--a\n\nouter\n--a--\n",
                # "a" closes there, so its part is a header section only.
                ["AmbiguousDelimiterDefect", "MalformedPartHeaderDefect"],
                id="dashes-in-an-enclosing-multipart",
            ),
            # The other way: "a" in "a--".
            pytest.param(
                b"a--",
                b"--a--\nContent-Type: multipart/mixed; boundary=a\n\n"
                b"--a\n\ninner\n--a--\n--a----\n",
                ["AmbiguousDelimiterDefect"],
                id="dashes-around-a-multipart",
            ),
            # RFC 2046 §5.1.1 compares only the beginning of a line.
            pytest.param(
                b"a",
                b"--a\n\nx\n--aZ\n\ny\n--a--\n",
                ["AmbiguousDelimiterDefect"],
                id="prefix",
            ),
            pytest.param(
                b"a",
                b"--a\nContent-Type: multipart/mixed; boundary=a0\n\n"
                b"--a0\n\nx\n--a0--\n--a--\n",
                # "a" has a line beginning with "--a", and "a0" begins "a".
                ["AmbiguousDelimiterDefect", "AmbiguousDelimiterDefect"],
                id="nested-prefix",
            ),
            # The enclosing boundary begins with the nested one: a reader
            # comparing the beginning of a line splits "a" at "--a0".
            pytest.param(
                b"a0",
                b"--a0\nContent-Type: multipart/mixed; boundary=a\n\n"
                b"--a\n\nx\n--a--\n--a0--\n",
                ["AmbiguousDelimiterDefect"],
                id="nested-is-a-prefix",
            ),
            # mail-parser ends a part with no delimiter line after it inside
            # a line: it would scan the beginning of an attachment only.
            pytest.param(
                b"_._",
                b"--_._\nContent-Transfer-Encoding: base64\n\nTVqQ--_._AAMA\n",
                ["AmbiguousDelimiterDefect"],
                id="inside-a-line-of-the-last-part",
            ),
            pytest.param(
                b"a",
                b"--a\nContent-Type: multipart/mixed; boundary=b\n\n"
                b"--b\n\nx--b\n--a--\n",
                ["AmbiguousDelimiterDefect"],
                id="inside-a-line-of-a-nested-multipart",
            ),
            # It also starts a part there when the first delimiter line closes.
            pytest.param(
                b"a",
                b"x--a\n\ny\n--a--\n",
                ["AmbiguousDelimiterDefect"],
                id="inside-a-line-before-the-closing-one",
            ),
            pytest.param(b"a", b"--a\n\nx--a\n--a--\n", [], id="inside-a-line"),
            pytest.param(b"a", b"--a\n\nx-a -- a\n", [], id="unclosed"),
            # Readers drop a final space of the boundary, or do not.
            pytest.param(
                b"b ", b"--b\n\nx\n--b--\n", ["InvalidBoundaryDefect"], id="final-space"
            ),
            # Transport padding, which every reader drops (RFC 2046 §5.1.1).
            pytest.param(b"Bnd", b"--Bnd \t\n\nx\n--Bnd--  \n", [], id="padding"),
            pytest.param(b"a" * 70, b"--" + b"a" * 70 + b"\n\nx\n", [], id="70"),
            pytest.param(b"a" * 71, b"--" + b"a" * 71 + b"\n\nx\n", [], id="71"),
            pytest.param(
                b"'()+_,-./:=? 9Zz",
                b"--'()+_,-./:=? 9Zz\n\nx\n",
                [],
                id="bchars",
            ),
            # Not ``bchars``, but what a quoted value holds to every reader:
            # a bounce of easy_ham/01542 (SpamAssassin public corpus).
            pytest.param(
                b"==_153@buffy.jpci.net==_",
                b"--==_153@buffy.jpci.net==_\n\nx\n",
                [],
                id="printable",
            ),
            pytest.param(b"a;b", b"--a;b\n\nx\n", ["InvalidBoundaryDefect"], id="semi"),
            pytest.param(
                b"a\\\\b", b"--a\\b\n\nx\n", ["InvalidBoundaryDefect"], id="backslash"
            ),
            pytest.param(
                b'a\\"b', b'--a"b\n\nx\n', ["InvalidBoundaryDefect"], id="quote"
            ),
            pytest.param(
                "aéb".encode(),
                "--aéb\n\nx\n".encode(),
                ["InvalidBoundaryDefect"],
                id="non-ascii",
            ),
            pytest.param(
                b"a",
                b"--a\n--\nContent-Type: text/html\n\nx\n--a--\n",
                ["MalformedPartHeaderDefect"],
                id="dash-line-of-the-sender",
            ),
        ],
    )
    def test_delimiters(self, boundary, body, defects):
        found = defects_of(self._multipart(boundary, body))
        assert [d for d in found if d in self._DELIMITER_DEFECTS] == defects

    @pytest.mark.parametrize(
        "body",
        [
            b"--d3\nContent-Type: text/plain\n\nouter\n--d3x\n"
            b"Content-Type: application/octet-stream; name=a.exe\n\nMZ\n--d3--\n",
            # The inner epilogue is a part to readers that split "d3" at
            # "--d30--".
            b"--d3\nContent-Type: multipart/mixed; boundary=d30\n\n"
            b"--d30\n\ninner\n--d30--\n"
            b"Content-Type: application/octet-stream; name=a.exe\n\nMZ\n--d3--\n",
        ],
    )
    def test_what_readers_matching_a_prefix_split_is_withheld(self, body):
        parsed = parse_email(self._multipart(b"d3", body))
        assert parsed["textBody"] == parsed["attachments"] == []

    def test_body_structure_holds_no_part_left_out(self):
        raw = self._multipart(b"a", b"--a\n\nx\n--a--\n--a\n\ny\n--a--\n")
        parsed = parse_email(raw, body_structure=True)
        assert parsed["textBody"] == parsed["attachments"] == []
        assert parsed["bodyStructure"]["subParts"] == []

    @pytest.mark.parametrize(
        ("boundary", "taken"),
        [
            (b"a\tb", b"a b"),
            (b"a\x01b", b"a?b"),
            (b"a\x7fb", b"a?b"),
            (b"a\xffb", b"a\xef\xbf\xbdb"),
        ],
    )
    def test_a_boundary_readers_read_otherwise_splits_nothing(self, boundary, taken):
        """rspamd turns a white space of the boundary into a space, a
        control character into "?" and a byte that is not UTF-8 into
        U+FFFD, where other readers keep it: the body is one attachment of
        unknown type."""
        raw = self._multipart(
            boundary,
            b"--" + boundary + b"\nContent-Type: text/plain\n\none\n"
            b"--" + taken + b"\nContent-Type: text/plain\n\nother\n"
            b"--" + taken + b"--\n",
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        assert parsed["bodyValues"] == {}
        assert [a["type"] for a in parsed["attachments"]] == [
            "application/octet-stream"
        ]
        assert "MalformedContentTypeDefect" in parsed["_ext"]["defects"]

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
        "AmbiguousDelimiterDefect",
        "MalformedPartHeaderDefect",
    }

    @pytest.mark.parametrize(
        ("encoding", "defects"),
        [
            # Lenient readers decode base64 from these, others do not: the
            # body is not shown.
            (b"base64;", ["UnrecognizedTransferEncodingDefect"]),
            (b"base-64", ["UnrecognizedTransferEncodingDefect"]),
            (b"Base64.", ["UnrecognizedTransferEncodingDefect"]),
            (b"base64 (c)", ["UnrecognizedTransferEncodingDefect"]),
            (b"bas64", ["UnrecognizedTransferEncodingDefect"]),
            (b"X-UUE", ["UnrecognizedTransferEncodingDefect"]),
            (b" BASE64 ", []),
        ],
    )
    def test_transfer_encoding_names(self, encoding, defects):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding:" + encoding + b"\n\naGk=\n"
        )
        assert defects_of(raw) == defects
        parsed = parse_email(raw)
        assert parsed is not None
        shown = "hi" if not defects else ""
        assert [v["value"] for v in parsed["bodyValues"].values()] == [shown]

    @pytest.mark.parametrize(
        ("encoding", "defects"),
        [
            # And the part rspamd decodes with it, not shown.
            (b"base64", ["InvalidMultipartContentTransferEncodingDefect"] * 2),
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

    @pytest.mark.parametrize(
        ("fields", "defects"),
        [
            (
                b"Content-Transfer-Encoding: base64\xff\n",
                ["UnrecognizedTransferEncodingDefect"],
            ),
            (
                b"Content-Transfer-Encoding: x\xe9\nContent-Transfer-Encoding: x\xe8\n",
                [
                    "DuplicateTransferEncodingDefect",
                    "ConflictingTransferEncodingDefect",
                    "UnrecognizedTransferEncodingDefect",
                ],
            ),
            (
                b'Content-Type: text/plain; name="\xc3\xa9.pdf"\n'
                b'Content-Type: text/plain; name="\xc3\xa8.pdf"\n',
                [
                    "DuplicateContentTypeDefect",
                    "ConflictingContentTypeDefect",
                    "ConflictingAttachmentNameDefect",
                ],
            ),
        ],
    )
    def test_mime_fields_with_bytes_past_ascii(self, fields, defects):
        """The stdlib gives a ``Header`` for such a value, which broke the
        parse; read as written, values that differ by such a byte differ."""
        raw = b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n" + fields + b"\nx\n"
        assert defects_of(raw) == defects

    def test_encodings_that_differ_are_not_decoded(self):
        """Readers take the first or the last one: the body is not shown."""
        raw = (
            b"From: a@b.co\nSubject: t\nContent-Type: text/plain\n"
            b"Content-Transfer-Encoding: 7bit\n"
            b"Content-Transfer-Encoding: base64\n\naGk=\n"
        )
        assert "ConflictingTransferEncodingDefect" in defects_of(raw)
        parsed = parse_email(raw)
        assert parsed is not None
        assert [v["value"] for v in parsed["bodyValues"].values()] == [""]

    def test_a_closing_line_a_nested_multipart_took_splits_nothing(self):
        """The multipart of "x--" takes the "--x--" after it, which then no
        longer closes nor delimits "x" for rspamd: it scans the html part as
        text of the part before, undecoded (``rspamadm mime dump``). Nothing
        is shown."""
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n'
            b'--x\nContent-Type: multipart/mixed; boundary="x--"\n\ninner\n'
            b"--x\nContent-Type: text/plain\n\nhello\n"
            b"--x--\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\n"
            b"PGgxPkVWSUw8L2gxPg==\n"
            b"--x\nContent-Type: text/plain\n\nend\n--x--\n"
        )
        assert "AmbiguousDelimiterDefect" in defects_of(raw)
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["bodyValues"] == {}
        assert parsed["attachments"] == []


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
        "disposition",
        [
            b"filename=\"safe.txt\"; filename*=UTF-8''evil.exe",
            b"filename*=UTF-8''safe.txt; filename=\"evil.exe\"",
            b"filename*0=sa; filename*1=fe.txt; filename=evil.exe",
            b"filename=safe.txt; filename*0*=UTF-8''ev; filename*1=il.exe",
            b"filename=safe.txt; filename=evil.exe",
        ],
    )
    def test_filenames_with_other_extensions(self, disposition):
        """rspamd takes the first of ``filename`` and ``filename*``, RFC 6266
        readers ``filename*``, others the last: no name is shown."""
        raw = self._one_part(
            b"Content-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; " + disposition + b"\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        assert [a["name"] for a in parsed["attachments"]] == [None]
        assert "ConflictingAttachmentExtensionDefect" in parsed["_ext"]["defects"]

    def test_an_rfc2231_filename(self):
        raw = self._one_part(
            b"Content-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename*=UTF-8''s%C3%BBr.txt\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert [a["name"] for a in parsed["attachments"]] == ["sûr.txt"]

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
            b"Content-Type: application/octet-stream\n"
            b"Content-Disposition: attachment; filename=r.pdf\n"
            b"Content-Disposition: attachment; filename=r.exe\n",
        ],
    )
    def test_every_name_is_compared(self, headers):
        assert "ConflictingAttachmentExtensionDefect" in defects_of(
            self._one_part(headers)
        )

    @pytest.mark.parametrize(
        ("headers", "where", "served"),
        [
            (
                b'Content-Type: application/pdf; name="r.pdf.exe"\n'
                b'Content-Disposition: attachment; filename="r.pdf"\n',
                "attachments",
                ("application/pdf", "r.pdf", "attachment"),
            ),
            # Inline, and of a type shown inline.
            (
                b'Content-Type: image/png; name="a"\n'
                b'Content-Disposition: inline; filename="a.png"\n',
                "textBody",
                ("image/png", "a.png", "inline"),
            ),
            # Text named ``a.exe`` by a reader is a file (TextNamedAsFileDefect).
            (
                b'Content-Type: text/plain; name="a.exe"\n'
                b'Content-Disposition: inline; filename="a.txt"\n',
                "attachments",
                ("text/plain", "a.txt", "inline"),
            ),
            # Sanitizing folds the fullwidth dot: rspamd checked no ".exe".
            (
                b'Content-Type: application/pdf; name="a.pdf"\n'
                b'Content-Disposition: attachment; filename="a\xef\xbc\x8eexe"\n',
                "attachments",
                ("application/pdf", "a_exe", "attachment"),
            ),
            # Two filenames: no name is read.
            (
                b"Content-Type: application/pdf\n"
                b"Content-Disposition: attachment; filename=r.pdf;"
                b" filename*=utf-8''r.exe\n",
                "attachments",
                ("application/pdf", None, "attachment"),
            ),
        ],
    )
    def test_a_file_named_with_two_extensions_is_served_under_its_filename(
        self, headers, where, served
    ):
        """As rspamd and RFC 2183 name it: the Content-Type ``name`` only
        without a ``filename``."""
        parsed = parse_email(self._one_part(headers), extensions=True)
        assert parsed is not None
        assert "ConflictingAttachmentExtensionDefect" in parsed["_ext"]["defects"]
        assert [(a["type"], a["name"], a["disposition"]) for a in parsed[where]] == [
            served
        ]

    def test_a_multipart_named_with_two_extensions_is_still_split(self):
        """No reader saves a multipart under its name: its parts stay."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; boundary=x\n\n--x\n"
            b'Content-Type: multipart/alternative; boundary=y; name="a.pdf"\n'
            b'Content-Disposition: inline; filename="a.exe"\n\n'
            b"--y\nContent-Type: text/plain\n\ninner\n--y--\n--x--\n"
        )
        parsed = parse_email(raw, extensions=True, body_structure=True)
        assert parsed is not None
        assert [b["type"] for b in parsed["textBody"]] == ["text/plain"]
        assert parsed["bodyStructure"]["subParts"][0]["type"] == "multipart/alternative"

    def test_unreadable_second_disposition_keeps_the_names_read(self):
        """An RFC 2231 section number past the int digit limit makes the
        stdlib's parameter accessors raise."""
        raw = self._one_part(
            b"Content-Type: application/octet-stream; name=r.pdf\n"
            b"Content-Disposition: attachment; filename=r.exe\n"
            b"Content-Disposition: attachment; filename*" + b"9" * 5000 + b"=x\n"
        )
        assert "ConflictingAttachmentExtensionDefect" in defects_of(raw)

    def test_a_field_that_does_not_read_is_not_compared(self):
        """Two to rspamd, one ("r.pdf name=r.exe") to the stdlib: no name."""
        raw = self._one_part(
            b"Content-Type: application/octet-stream; name=r.pdf name=r.exe\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        assert [a["name"] for a in parsed["attachments"]] == [None]
        assert parsed["_ext"]["defects"] == ["MalformedContentTypeDefect"]

    @pytest.mark.parametrize("fallback", ["windows-1252", None])
    def test_a_name_in_a_charset_not_known_is_not_compared(self, fallback):
        raw = self._one_part(
            b"Content-Type: application/octet-stream; name*=x-foo''a.ex%E9\n"
            b"Content-Disposition: attachment; filename*=utf-8''a.ex%C3%A9\n"
        )
        options = ParseOptions(fallback_charset=fallback)
        parsed = parse_email(raw, extensions=True, options=options)
        assert parsed is not None
        assert parsed["_ext"]["defects"] == []

    def test_names_after_an_unreadable_disposition_are_read(self):
        raw = self._one_part(
            b"Content-Type: application/octet-stream; name=r.pdf\n"
            b"Content-Disposition: attachment; filename*" + b"9" * 5000 + b"=x\n"
            b"Content-Disposition: attachment; filename=r.exe\n"
        )
        assert "ConflictingAttachmentExtensionDefect" in defects_of(raw)


class TestBodiesThatDoNotDecodeAlikeAreWithheld:
    """Decoders differ on damaged input: rspamd joins "inv=\\rJUNK\\noice"
    as "invJUNK\\noice" where the stdlib reads "invoice". Such a body is
    not shown. Base64 is decoded up to its first "="
    (``TestDataAfterAnEarlyPadding``)."""

    @pytest.mark.parametrize(
        ("encoding", "payload", "expected", "defects"),
        [
            pytest.param(
                b"base64",
                b"aGk=\nhello world",
                b"hi",
                ["Base64DataAfterPaddingDefect"],
                id="text-after-pad",
            ),
            pytest.param(
                b"base64",
                b"aGVsbG8NCg==\nDQotLS0t\n",
                b"hello\r\n",
                ["Base64DataAfterPaddingDefect"],
                id="ezmlm-footer",
            ),
            pytest.param(
                b"base64",
                b"aGV5DQo=\ntLS0t\n",
                b"hey\r\n",
                ["Base64DataAfterPaddingDefect"],
                id="after-xxx-pad",
            ),
            pytest.param(
                b"base64",
                b"aG=k\nhello",
                b"h",
                ["Base64DataAfterPaddingDefect"],
                id="pad-inside-a-group",
            ),
            pytest.param(
                b"base64",
                b"aGVsb=\nhello",
                None,
                ["InvalidBase64Defect"],
                id="one-char-before-the-pad",
            ),
            pytest.param(b"base64", b"x", None, ["InvalidBase64Defect"], id="one-char"),
            pytest.param(
                b"base64",
                b"U01VR0dMRUQ",
                None,
                ["InvalidBase64Defect"],
                id="no-padding",
            ),
            # RFC 2045 §6.8: what is not of the alphabet is ignored.
            pytest.param(
                b"base64", b"U01VR0!!dMRUQ=", b"SMUGGLED", [], id="not-alphabet"
            ),
            pytest.param(
                b"base64",
                b"U01V\r\n R0dM\tRUQ=\r\n",
                b"SMUGGLED",
                [],
                id="white-space",
            ),
            pytest.param(
                b"quoted-printable",
                b"inv=\rJUNK\noice",
                None,
                ["InvalidQuotedPrintableDefect"],
                id="qp-cr",
            ),
            pytest.param(
                b"quoted-printable",
                b"a==41",
                None,
                ["InvalidQuotedPrintableDefect"],
                id="qp-pair",
            ),
            # rspamd reads "xevil-phish.com" where the raw body shows the
            # link "evil-phish.com".
            pytest.param(
                b"quoted-printable",
                b"x=\nevil-phish.com =ZZ",
                None,
                ["InvalidQuotedPrintableDefect"],
                id="qp-split-link",
            ),
            pytest.param(
                b"quoted-printable",
                b"a=3d=\r\nb=\nc",
                b"a=bc\n",
                [],
                id="qp",
            ),
            # Not of RFC 2045: rspamd decodes it, other readers do not.
            pytest.param(
                b"x-uuencode",
                b"begin 644 a.txt\n(4TU51T=,140 \n`\nend",
                None,
                ["UnrecognizedTransferEncodingDefect"],
                id="uu",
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

        part = _read_message(raw)[0]
        assert _decoded_part_body(part) == expected
        assert defects_of(raw) == defects

    def test_withheld_text_and_attachment(self):
        """The text is empty and an encoding problem; the attachment, served
        for download, is empty."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="b"\n\n'
            b"--b\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n\n"
            b"<a href=https://evil.test>pay</a>\n"
            b"--b\nContent-Type: text/html\nContent-Transfer-Encoding: base64\n"
            b"Content-Disposition: attachment; filename=invoice.html\n\n"
            b"<script>run(1)</script>\n"
            b"--b--\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert list(parsed["bodyValues"].values()) == [
            {"value": "", "isEncodingProblem": True, "isTruncated": False}
        ]
        assert parsed["preview"] == ""
        assert [
            (a["name"], a["size"], a["content"], a.get("isEncodingProblem"))
            for a in parsed["attachments"]
        ] == [("invoice.html", 0, b"", True)]
        inline = parse_email(raw, body_values=False)
        assert inline is not None
        assert [
            (p["content"], p.get("isEncodingProblem")) for p in inline["htmlBody"]
        ] == [("", True)]

    @pytest.mark.parametrize(
        ("charset", "body", "flagged"),
        [
            (b"utf-8", b"caf\xc3\xa9", False),
            # Read in fallback_charset.
            (b"utf-8", b"caf\xe9", True),
            # Not read.
            (b"unicode_escape", b"cafe", True),
        ],
    )
    def test_encoding_problem_on_the_part(self, charset, body, flagged):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: text/plain; charset=" + charset + b"\n\n" + body + b"\n"
        )
        parsed = parse_email(raw, body_values=False)
        assert parsed is not None
        [part] = parsed["textBody"]
        assert part.get("isEncodingProblem", False) is flagged

    @pytest.mark.parametrize(
        ("encoding", "payload", "shown"),
        [
            # rspamd decodes it with the base64 of the multipart.
            (b"base64", b"Invoice\nPayNow\n", ""),
            (b"base64;", b"Invoice\nPayNow\n", ""),
            # Not base64 to rspamd: it is scanned as it is.
            (b"base64", b"Invoice due\n", "Invoice due"),
            (b"quoted-printable", b"Invoice\nPayNow\n", "Invoice\nPayNow"),
            (b"7bit", b"Invoice\nPayNow\n", "Invoice\nPayNow"),
        ],
    )
    def test_part_without_an_encoding_in_an_encoded_multipart(
        self, encoding, payload, shown
    ):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="b"\n'
            b"Content-Transfer-Encoding: " + encoding + b"\n\n"
            b'--b\nContent-Type: multipart/alternative; boundary="c"\n\n'
            b"--c\nContent-Type: text/plain\n\n" + payload + b"--c--\n--b--\n"
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert [v["value"] for v in parsed["bodyValues"].values()] == [shown]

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


class TestDataAfterAnEarlyPadding:
    """ezmlm appends its footer to a base64 body encoded apart, after the
    body's padding. Every decoder reads the data up to the first "="
    alike; past it, some stop (Perl's MIME::Base64, rspamd with
    ``rspamd-base64-padding.patch``) and others go on, each its own way. So
    that much is shown, of any part."""

    TEXT = b"Content-Type: text/plain\n"
    FOOTER = b"aGVsbG8NCg==\nDQotLS0t\n"

    @pytest.mark.parametrize(
        ("payload", "headers", "options", "where", "content"),
        [
            # ezmlm: the footer, "\r\n----", encoded apart.
            (FOOTER, TEXT, {}, "textBody", "hello\r\n"),
            # "hi", then "hello world".
            (b"aGk=\nhello world", TEXT, {}, "textBody", "hi"),
            (b"Y2Fmw6kNCg==\n/w0K\n", TEXT, {}, "textBody", "café\r\n"),
            (
                b"aGVsbG8NCg==\n/w0K\n",
                TEXT,
                {"fallback_charset": None},
                "textBody",
                "hello\r\n",
            ),
            (
                b"aGVsbG8NCg==\n" + base64.b64encode(b"<html><body>x</body>"),
                TEXT,
                {},
                "textBody",
                "hello\r\n",
            ),
            (
                b"aGVsbG8NCg==\n" + base64.b64encode(b"\x01" * 64),
                TEXT,
                {},
                "textBody",
                "hello\r\n",
            ),
            # rspamd 4.3.4 reads "evil.comx.example" without the patch.
            (
                base64.b64encode(b"go https://evil.com")
                + b"\n"
                + base64.b64encode(b"x.example/"),
                TEXT,
                {},
                "textBody",
                "go https://evil.com",
            ),
            (b"aGV5DQo=\ntLS0t\n", TEXT, {}, "textBody", "hey\r\n"),
            # 100 "=".
            (b"aGVsbG8NCg==\n" + b"DQ==\n" * 49, TEXT, {}, "textBody", "hello\r\n"),
            (
                b"aGVsbG8NCg==\n" + b"DQ==\n" * 49 + b"DQo=\n",
                TEXT,
                {},
                "textBody",
                "hello\r\n",
            ),
            (FOOTER, b"Content-Type: text/html\n", {}, "htmlBody", "hello\r\n"),
            (
                FOOTER,
                b'Content-Type: text/plain; name="a.txt"\n',
                {},
                "textBody",
                "hello\r\n",
            ),
            (
                FOOTER,
                TEXT + b"Content-Disposition: attachment\n",
                {},
                "attachments",
                b"hello\r\n",
            ),
            (FOOTER, b"Content-Type: image/png\n", {}, "textBody", "aGVsbG8NCg=="),
        ],
    )
    def test_data_up_to_the_padding_is_shown(
        self, payload, headers, options, where, content
    ):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            + headers
            + b"Content-Transfer-Encoding: base64\n\n"
            + payload
            + b"\n"
        )
        parsed = parse_email(
            raw, extensions=True, body_values=False, options=ParseOptions(**options)
        )
        assert parsed is not None
        assert "Base64DataAfterPaddingDefect" in parsed["_ext"]["defects"]
        [part] = parsed[where]
        assert part["content"] == content
        assert not part.get("isEncodingProblem")


class TestPartsReadAsAnotherType:
    """rspamd 4.3.4's lua_magic picks a part's type from its name and
    content: such a part is a file here, not text it did not read."""

    @staticmethod
    def _parsed(headers: bytes, body: bytes, top: bytes = b"") -> dict:
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/alternative; boundary=b\n\n"
            b"--b\n" + top + headers + b"\n" + body + b"\n--b--\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert parsed is not None
        return parsed

    @pytest.mark.parametrize(
        "headers",
        [
            b'Content-Type: text/html; name="note.eml"\n',
            b"Content-Type: text/plain\n"
            b'Content-Disposition: inline; filename="NOTE.EML"\n',
            b"Content-Type: text/plain\n"
            b"Content-Disposition: inline; filename*=utf-8''note%2Eeml\n",
            b'Content-Type: image/png; name="x.eml"\n',
        ],
    )
    def test_a_part_named_as_a_message_is_a_file(self, headers):
        """rspamd parses it as a message: HTML in it is then text without
        its links."""
        parsed = self._parsed(headers, b'<a href="https://evil.example/">x</a>')
        assert parsed["textBody"] == parsed["htmlBody"] == []
        assert len(parsed["attachments"]) == 1
        assert "PartNamedAsMessageDefect" in parsed["_ext"]["defects"]

    def test_a_message_named_as_one_is_one(self):
        parsed = self._parsed(
            b'Content-Type: message/rfc822; name="x.eml"\n', b"Subject: s\n\nx"
        )
        assert "PartNamedAsMessageDefect" not in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "body",
        [
            b"<p>a</p><p>b</p><p>c</p><p>d</p>",
            b"<html>\n<p>x <!-- https://evil.example/ --></p>",
            b"<!DOCTYPE html>\n<p>x</p>",
            b"<body><table><tr><td>x</td></tr></table></body>",
            b'<div><a href="x">y</a><span>z</span><P>w',
            b"<script>x</script><script>y</script>",
        ],
    )
    def test_text_starting_with_html_is_a_file(self, body):
        parsed = self._parsed(b"Content-Type: text/plain\n", body)
        assert parsed["textBody"] == parsed["htmlBody"] == []
        assert len(parsed["attachments"]) == 1
        assert "PlainTextReadAsHtmlDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "headers",
        [
            b"Content-Type: text/plain; name*=x-bogus''a.html\n"
            b"Content-Disposition: inline\n",
            b"Content-Type: text/plain\n"
            b"Content-Disposition: inline; filename*=x-bogus''a.html\n",
        ],
    )
    def test_text_with_a_name_not_read_is_a_file(self, headers):
        """rspamd reads ``a.html``, so the text as HTML."""
        parsed = self._parsed(headers, b"x <!-- https://evil.example/ -->")
        assert parsed["textBody"] == parsed["htmlBody"] == []
        assert [part["name"] for part in parsed["attachments"]] == [None]
        assert "TextNamedAsFileDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize("name", [b"page.html", b"PAGE.HTM"])
    def test_text_named_as_html_is_a_file(self, name):
        parsed = self._parsed(
            b'Content-Type: text/plain; name="' + name + b'"\n', b"just text"
        )
        assert parsed["textBody"] == parsed["htmlBody"] == []
        assert "PlainTextReadAsHtmlDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "body",
        [
            pytest.param(b"<html>\nx", id="weight-32"),
            pytest.param(b"<p>a</p><p>b</p><p>c</p>", id="weight-30"),
            pytest.param(b"<param><pre>a < b, <a>x", id="no-pattern"),
            pytest.param(b"x" * 4096 + b"<html><body>x</body></html>", id="late"),
        ],
    )
    def test_text_with_less_markup_is_text(self, body):
        parsed = self._parsed(b"Content-Type: text/plain\n", body)
        assert [part["type"] for part in parsed["textBody"]] == ["text/plain"]
        assert parsed["_ext"]["defects"] == []

    def test_html_named_as_html_is_html(self):
        parsed = self._parsed(
            b'Content-Type: text/html; name="page.html"\n', b"<p>x</p>" * 5
        )
        assert [part["type"] for part in parsed["htmlBody"]] == ["text/html"]
        assert parsed["_ext"]["defects"] == []

    @pytest.mark.parametrize(
        ("headers", "body"),
        [
            # No Content-Type, first 4 KB binary: rspamd reads only its URLs.
            (b"", b"\x01\x02" * 40 + b"pay at https://evil.example/"),
            (b"Content-Type: text/plain\n", b"GIF89a\x01\x00\x01\x00\x00\x00" + b"x"),
            (b"Content-Type: text/html\n", b"\x00" * 3 + b"<p>x</p>" * 10),
            # The archives rspamd opens: once it lists a file, no text.
            (b"Content-Type: text/plain\n", b"PK\x03\x04" + b"lorem ipsum\n" * 7000),
            (b"Content-Type: text/plain\n", b"Rar!\x1a\x07\x00" + b"x" * 1000),
            (b"Content-Type: text/plain\n", b"Rar!\x1a\x07\x01\x00" + b"x" * 1000),
            (b"Content-Type: text/html\n", b"7z\xbc\xaf\x27\x1c" + b"x" * 1000),
            (b"Content-Type: text/plain\n", b"\x1f\x8b\x08" + b"x" * 1000),
            # "MZ" is a program, where rspamd looks for a zip from the end.
            (b"Content-Type: text/plain\n", b"MZ " + b"x" * 80000 + b"PK\x05\x06"),
            # One control anywhere.
            (b"Content-Type: text/plain\n", b"x" * 100000 + b"\x7f"),
            (b"Content-Type: text/html\n", b"<p>x</p>" * 10 + b"\x00"),
        ],
    )
    def test_binary_text_is_a_file(self, headers, body):
        parsed = self._parsed(headers, body)
        assert parsed["textBody"] == parsed["htmlBody"] == []
        assert len(parsed["attachments"]) == 1
        assert "BinaryTextDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "headers",
        [
            # rspamd reads it as the format it starts with and names.
            b'Content-Disposition: inline; filename="a.pdf"\n',
            b'Content-Type: text/plain; name="a.ics"\nContent-Disposition: inline\n',
            b'Content-Type: text/html; name="a.xml"\n',
            # Where rspamd looks for an archive, at its end too.
            b'Content-Type: text/plain; name="a.zip"\n',
            b'Content-Type: text/plain\nContent-Disposition: inline; filename="a.7Z."\n',
        ],
    )
    def test_text_named_as_a_file_is_a_file(self, headers):
        parsed = self._parsed(headers, b"%PDF-1.4\nBEGIN:VCALENDAR\nhttps://x.test/")
        assert parsed["textBody"] == parsed["htmlBody"] == []
        assert len(parsed["attachments"]) == 1
        assert "TextNamedAsFileDefect" in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "headers",
        [
            b'Content-Type: text/plain; name="notes.txt"\n',
            b'Content-Disposition: inline; filename="README"\n',
            b'Content-Type: text/html; name="page.HTM"\n',
        ],
    )
    def test_text_named_as_text_is_text(self, headers):
        parsed = self._parsed(headers, b"just text")
        assert len(parsed["textBody"]) == 1
        assert "TextNamedAsFileDefect" not in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(
        "body",
        [
            b"\t\r\n\x0b\x0c\x0e\x0f\x1b" * 20,
            b'\x1b$B$"\x1b(B' * 50,
        ],
    )
    def test_white_space_and_iso_2022_shifts_are_text(self, body):
        parsed = self._parsed(b"Content-Type: text/plain\n", body)
        assert [part["type"] for part in parsed["textBody"]] == ["text/plain"]
        assert "BinaryTextDefect" not in parsed["_ext"]["defects"]


@pytest.mark.parametrize(
    "charset", ["unicode_escape", "Raw-Unicode-Escape", "punycode", "idna", "charmap"]
)
class TestCharsetsThatAreNoCharacterSet:
    """Python decodes ``\\x76`` as "v" under ``unicode_escape``; rspamd does
    not know these names and scans the bytes as they are (checked with
    ``rspamadm mime dump``). Not in ``charsets.CHARSETS``, they are not
    read."""

    def test_subject(self, charset):
        word = b"=?%s?q?\\x76\\x69agra?=" % charset.encode()
        raw = b"From: a@b.co\r\nSubject: " + word + b"\r\n\r\nx\r\n"
        assert parse_email(raw)["subject"] == word.decode()

    def test_body(self, charset):
        raw = (
            b"From: a@b.co\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: text/plain; charset=%s\r\n\r\n\\x76\\x69agra"
            % charset.encode()
        )
        body = parse_email(raw)["bodyValues"]["1"]
        assert body == {"value": "", "isEncodingProblem": True, "isTruncated": False}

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


_NUL = ["MalformedPartHeaderDefect", "NulInHeaderDefect"]


class TestIetfDraftAnomalyClasses:
    """The classes named by draft-chen-email-mime-ambiguity-defense.

    That draft enumerates the constructs an ingress filter should treat
    as ambiguous rather than resolve silently. These are the ones the
    stdlib does not already flag for us.
    """

    def test_control_char_in_mime_header(self):
        """A NUL in a filename is read three ways: stripped, truncated at
        the NUL, or kept. Same part, three names: its header section is not
        read."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: application/octet-stream\n"
            b'Content-Disposition: attachment; filename="report.pdf\x00.exe"\n'
            b"\nAAA\n--x--\n"
        )
        assert {"MalformedPartHeaderDefect", "NulInHeaderDefect"} <= set(
            defects_of(raw)
        )
        parsed = parse_email(raw)
        assert parsed is not None
        assert [(a["type"], a["name"]) for a in parsed["attachments"]] == [
            ("application/octet-stream", None)
        ]

    def test_nul_in_a_part_without_header_section(self):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"Content-Type: text/plain\x00\n--x--\n"
        )
        assert "NulInHeaderDefect" in defects_of(raw)

    def test_nul_in_a_text_body(self):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n--x\n'
            b"\nt\x00xt\n--x\nno header\x00\n--x--\n"
        )
        assert "NulInHeaderDefect" not in defects_of(raw)

    @pytest.mark.parametrize(
        "part", [b"no header", b"Dear customer\r\nhttp://evil.test/"]
    )
    def test_text_with_no_empty_line_is_not_shown(self, part):
        """mail-parser reads a part with no empty line as all header, rspamd
        and the stdlib as a body: it is an empty attachment of unknown
        type."""
        raw = (
            b"From: a@b.co\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="x"\r\n\r\n--x\r\n'
            b"\r\nshown\r\n--x\r\n" + part + b"\r\n--x--\r\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert "MalformedPartHeaderDefect" in parsed["_ext"]["defects"]
        assert [v["value"] for v in parsed["bodyValues"].values()] == ["shown"]
        assert [(a["type"], a["size"]) for a in parsed["attachments"]] == [
            ("application/octet-stream", 0)
        ]

    @pytest.mark.parametrize(
        ("header", "expected"),
        [
            (b"Content-Type: text/plain\x01", ["ControlCharInHeaderDefect"]),
            # Some readers end a name or a value at a NUL, or drop it:
            # ``Content-Transfer-Encoding\0: base64`` is a field to them.
            (b"Content-Type: text/plain\x00", _NUL),
            (b"Content-Transfer-Encoding\x00: base64", _NUL),
            (b" \x00", _NUL),
            (b"X-Note: a\x00b", _NUL),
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
            "MalformedPartHeaderDefect",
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
    def test_nul_in_a_header_value_is_dropped(self, headers, body, shown, html):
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
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["bodyValues"] == {}
        assert parsed["attachments"] == []

    @pytest.mark.parametrize(
        ("params", "flagged"),
        [
            pytest.param(b"boundary*0=y", True, id="one-piece"),
            pytest.param(b"boundary*0=a; boundary*1=b", True, id="two-pieces"),
            pytest.param(b"boundary*0*=utf-8''y", True, id="encoded-piece"),
            pytest.param(b"boundary*=utf-8''y", True, id="extended-value"),
            # rspamd converts it to "é", we keep the byte: we would split at
            # delimiter lines it does not.
            pytest.param(b"boundary*=iso-8859-1''%E9y", True, id="charset"),
            pytest.param(b"boundary=y; boundary*=utf-8''y", True, id="after-plain"),
            pytest.param(b"boundary=y", False, id="plain"),
            pytest.param(b"boundary=y; name*0=z", False, id="other-parameter"),
        ],
    )
    def test_rfc2231_boundary(self, params, flagged):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: multipart/mixed; " + params + b"\n\n"
            b"--y\nContent-Type: text/plain\n\nhi\n--y--\n"
        )
        assert ("Rfc2231BoundaryDefect" in defects_of(raw)) is flagged
        # Refused for the RFC 2231 form, whether a plain one is there or not.
        assert "NoBoundaryInMultipartDefect" not in defects_of(raw)
        parsed = parse_email(raw)
        assert parsed is not None
        shown = [v["value"] for v in parsed["bodyValues"].values()]
        assert shown == ([] if flagged else ["hi"])

    def test_encoded_word_boundary_splits_nothing(self):
        """rspamd splits at "--y", the stdlib at "--=?utf-8?q?y?="."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="=?utf-8?q?y?="\n\n'
            b"--=?utf-8?q?y?=\nContent-Type: text/plain\n\none\n--=?utf-8?q?y?=--\n"
            b"--y\nContent-Type: text/plain\n\nother\n--y--\n"
        )
        assert "EncodedWordInBoundaryDefect" in defects_of(raw)
        parsed = parse_email(raw)
        assert parsed is not None
        assert parsed["bodyValues"] == {}

    def test_encoded_word_in_parameter(self):
        """RFC 2231 is the mechanism for non-ASCII parameters; RFC 2047
        encoded-words are not permitted there. We decode them, so a
        program that doesn't sees a different filename than the user."""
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
    where one parser finds it and another does not.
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
        payload exists only after a reassembly that a program reading one
        message never performs."""
        raw = (
            b"From: o@x.co\r\nTo: a@b.co\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: message/partial; id="x@y"; number=1; total=2\r\n\r\n'
            b"From: inner@x.co\r\nSubject: half\r\n\r\nfragment\r\n"
        )
        assert "PartialMessageDefect" in self._defects(raw)

    def test_message_external_body_is_flagged(self):
        """The content is fetched from elsewhere, so it is not in this
        message for anyone to check."""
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


class TestPartDefects:
    """Each part carries its own defects; ``_ext.defects`` holds them all."""

    RAW = (
        b"From: a@b.co\r\nSubject: t\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: multipart/mixed; boundary=x\r\n\r\n"
        b"--x\r\nContent-Type: text/plain\r\n\r\nclean\r\n"
        b"--x\r\nContent-Type: text/plain\r\nContent-Transfer-Encoding: base64\r\n"
        b"\r\naGk=\r\nhello\r\n"
        b"--x\r\nContent-Type: application/pdf\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\nQ\r\n"
        b"--x\r\nContent-Type: text/plain; name=a.html\r\n\r\n<b>x</b>\r\n"
    )

    def _parsed(self):
        return parse_email(
            self.RAW, extensions=True, body_values=False, body_structure=True
        )

    @staticmethod
    def _defects(part):
        return part["_ext"]["defects"] if "_ext" in part else None

    def test_each_part_carries_its_own(self):
        parsed = self._parsed()
        assert [self._defects(p) for p in parsed["textBody"]] == [
            None,
            ["Base64DataAfterPaddingDefect"],
        ]
        assert [self._defects(p) for p in parsed["attachments"]] == [
            ["InvalidBase64Defect"],
            ["PlainTextReadAsHtmlDefect"],
        ]

    def test_a_multipart_carries_its_own_in_body_structure(self):
        tree = self._parsed()["bodyStructure"]
        assert self._defects(tree) == ["CloseBoundaryNotFoundDefect"]
        assert [self._defects(p) for p in tree["subParts"]] == [
            None,
            ["Base64DataAfterPaddingDefect"],
            ["InvalidBase64Defect"],
            ["PlainTextReadAsHtmlDefect"],
        ]

    def test_the_message_holds_them_all(self):
        parsed = self._parsed()
        assert sorted(parsed["_ext"]["defects"]) == [
            "Base64DataAfterPaddingDefect",
            "CloseBoundaryNotFoundDefect",
            "InvalidBase64Defect",
            "PlainTextReadAsHtmlDefect",
        ]

    def test_a_clean_message_has_none(self):
        parsed = parse_email(CLEAN, extensions=True, body_structure=True)
        parts = [*parsed["textBody"], parsed["bodyStructure"]]
        assert all("_ext" not in p for p in parts)


class TestTextNotShownAsWritten:
    """Each text part with ``isEncodingProblem`` names why."""

    @pytest.mark.parametrize(
        ("content_type", "body", "fallback", "value", "defect"),
        [
            (
                b"text/plain; charset=x-foo",
                b"hi",
                "windows-1252",
                "",
                "UnknownCharsetDefect",
            ),
            (
                b"text/plain",
                b"caf\xe9",
                "windows-1252",
                "caf\xe9",
                "FallbackCharsetDefect",
            ),
            (
                b"text/plain; charset=utf-8",
                b"caf\xe9",
                None,
                "",
                "FallbackCharsetDefect",
            ),
            (
                b"text/plain; charset=iso-2022-jp",
                b"\x1b$B\x1b(B",
                "windows-1252",
                "",
                "InvalidIso2022JpDefect",
            ),
            (b"text/plain; charset=utf-8", b"caf\xc3\xa9", None, "caf\xe9", None),
        ],
    )
    def test_the_part_names_it(self, content_type, body, fallback, value, defect):
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: " + content_type + b"\n\n" + body
        )
        parsed = parse_email(
            raw,
            extensions=True,
            body_values=False,
            options=ParseOptions(fallback_charset=fallback),
        )
        assert parsed is not None
        [part] = parsed["textBody"]
        assert part["content"] == value
        assert part.get("isEncodingProblem", False) is (defect is not None)
        assert part.get("_ext") == ({"defects": [defect]} if defect else None)
        assert parsed["_ext"]["defects"] == ([defect] if defect else [])

    def test_a_text_attachment_is_not_read(self):
        """Served as written: its charset is no problem."""
        raw = (
            b"From: a@b.co\nSubject: t\nMIME-Version: 1.0\n"
            b"Content-Type: text/plain; charset=x-foo\n"
            b"Content-Disposition: attachment; filename=a.txt\n\nhi"
        )
        assert defects_of(raw) == []


class TestPartsInAnEncodedMultipart:
    @pytest.mark.parametrize(
        ("encoding", "defect"),
        [
            (b"base64", "InvalidMultipartContentTransferEncodingDefect"),
            (b"base64;", "UnrecognizedTransferEncodingDefect"),
        ],
    )
    def test_a_part_decoded_with_it_carries_its_defect(self, encoding, defect):
        """rspamd decodes a part without an encoding that looks like base64
        with the multipart's: it is not shown, and says why."""
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n'
            b"Content-Transfer-Encoding: " + encoding + b"\n\n"
            b"--x\nContent-Type: text/plain\n\naGk=\n"
            b"--x\nContent-Type: text/plain\n\nnot base64\n--x--\n"
        )
        parsed = parse_email(raw, extensions=True, body_values=False)
        assert parsed is not None
        encoded, shown = parsed["textBody"]
        assert shown["content"] == "not base64"
        assert encoded["isEncodingProblem"] is True
        assert encoded["_ext"] == {"defects": [defect]}
        assert "_ext" not in shown
        assert parsed["_ext"]["defects"] == [defect, defect]


class TestEncodedMessage:
    @pytest.mark.parametrize(
        ("encoding", "defect"),
        [
            (b"base64", True),
            (b"quoted-printable", True),
            (b"7bit", False),
            (b"8bit", False),
        ],
    )
    def test_a_message_part_is_not_encoded(self, encoding, defect):
        """RFC 2046 §5.2.1: reported, as readers decode it alike."""
        inner = b"From: b@c.co\nSubject: in\n\nhi\n"
        body = base64.b64encode(inner) if encoding == b"base64" else inner
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/mixed; boundary="x"\n\n'
            b"--x\nContent-Type: message/rfc822\n"
            b"Content-Transfer-Encoding: " + encoding + b"\n\n" + body + b"\n--x--\n"
        )
        assert ("EncodedMessageDefect" in defects_of(raw)) is defect

    def test_a_digest_part_is_a_message(self):
        raw = (
            b"From: a@b.co\nMIME-Version: 1.0\n"
            b'Content-Type: multipart/digest; boundary="x"\n\n'
            b"--x\nContent-Transfer-Encoding: base64\n\n"
            + base64.b64encode(b"Subject: in\n\nhi\n")
            + b"\n--x--\n"
        )
        assert defects_of(raw) == ["EncodedMessageDefect"]


class TestWithheld:
    """``_ext.withheld``: parts left out of the body projections."""

    @staticmethod
    def _multipart(params: bytes, body: bytes = b"--x\n\nhi\n--x--\n") -> bytes:
        return (
            b"From: a@b.co\nMIME-Version: 1.0\nContent-Type: multipart/mixed"
            + params
            + b"\n\n"
            + body
        )

    @pytest.mark.parametrize(
        ("raw", "options", "withheld"),
        [
            pytest.param(CLEAN, {}, False, id="clean"),
            pytest.param(
                b"From: a@b.co\nMIME-Version: 1.0\nContent-Type: text/plain\n"
                b"Content-Transfer-Encoding: base64\n\nQ\n",
                {},
                False,
                id="a-leaf-withheld-is-listed",
            ),
            pytest.param(
                _multipart(b'; boundary="x"', b"--x\n\nhi\n"),
                {},
                False,
                id="not-closed",
            ),
            pytest.param(_multipart(b""), {}, True, id="no-boundary"),
            pytest.param(
                _multipart(b'; boundary="=?x?="'), {}, True, id="encoded-word"
            ),
            pytest.param(_multipart(b'; boundary="x "'), {}, True, id="invalid"),
            pytest.param(
                _multipart(b'; boundary="x"; boundary="y"'), {}, True, id="conflicting"
            ),
            pytest.param(
                _multipart(b'; boundary="x"', b"hi\n"), {}, True, id="start-not-found"
            ),
            pytest.param(
                _multipart(
                    b'; boundary="x"',
                    b"--x\nContent-Type: multipart/mixed; boundary=y\n\n"
                    b"--y\n\nhi\n--y--\n--x--\n",
                ),
                {"max_mime_nesting_depth": 0},
                True,
                id="nesting-limit",
            ),
            pytest.param(
                _multipart(b'; boundary="x"', b"--x\n\na\n--x\n\nb\n--x--\n"),
                {"max_mime_parts": 2},
                True,
                id="part-limit",
            ),
            pytest.param(
                _multipart(b'; boundary="x"', b"--x\n\nhi\n--X\n\nho\n--x--\n"),
                {},
                True,
                id="ambiguous",
            ),
        ],
    )
    def test_withheld(self, raw, options, withheld):
        parsed = parse_email(raw, extensions=True, options=ParseOptions(**options))
        assert parsed is not None
        assert parsed["_ext"]["withheld"] is withheld

    def test_a_walk_error(self, monkeypatch):
        def fail(*args, **kwargs):
            raise ValueError("boom")

        monkeypatch.setattr(parser_module, "_parse_body_structure", fail)
        parsed = parse_email(CLEAN, extensions=True)
        assert parsed is not None
        assert parsed["_ext"]["defects"][0] == "BodyStructureWalkError"
        assert parsed["_ext"]["withheld"] is True
