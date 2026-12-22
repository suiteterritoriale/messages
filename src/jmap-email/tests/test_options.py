"""Tests for the per-call :class:`ParseOptions` context.

Pin the behavior that:
- The default caps are the documented values.
- ``ParseOptions`` is frozen (a returned dict cannot be mutated by a
  caller and have that leak across other call sites).
- Custom ``options=`` actually changes parser behavior — both wider
  (a parse that would have truncated now succeeds) and tighter
  (a parse that would have succeeded now truncates).
- Concurrent calls with different ``options=`` do not interfere.
"""

import base64
import binascii
import logging
import threading
from dataclasses import FrozenInstanceError

import pytest

from jmap_email import DEFAULT_PARSE_OPTIONS, ParseOptions, parse_addresses, parse_email

# The start of a carried message, and a multipart of the parts put in "%s".
MESSAGE = b"Content-Type: message/rfc822\n\n"
MANY = b"Content-Type: multipart/mixed; boundary=in\n\n%s"


class TestParseOptionsShape:
    """The dataclass is the public contract."""

    def test_default_caps_are_the_documented_values(self):
        """Literals, not a comparison against the same field: changing a
        default has to be a deliberate act that trips this."""
        defaults = ParseOptions()
        assert defaults.max_mime_nesting_depth == 31  # rspamd's depth
        assert defaults.max_mime_parts == 1000  # Go multipartmaxparts
        assert defaults.max_header_value_bytes == 102_400  # Postfix header_size_limit
        assert defaults.max_header_fields == 1000
        assert defaults.max_mime_header_bytes == 1_000_000
        assert defaults.max_address_list_bytes == 100_000

    def test_default_preview_cap_is_the_rfc_ceiling(self):
        """``max_preview_chars`` defaults to 256, the RFC 8621 §4.1.4
        ceiling for ``preview`` (a hard MUST NOT)."""
        assert ParseOptions().max_preview_chars == 256

    def test_windows_1252_fallback_charset_by_default(self):
        assert ParseOptions().fallback_charset == "windows-1252"
        assert ParseOptions().fallback_codec == "cp1252"

    def test_no_fallback_charset(self):
        """Stock rspamd has none: it guesses the charset."""
        assert ParseOptions(fallback_charset=None).fallback_codec is None

    @pytest.mark.parametrize(
        ("label", "codec"),
        [("Windows-1252", "cp1252"), ("latin1", "latin-1"), ("gbk", "gbk")],
    )
    def test_fallback_codec(self, label, codec):
        assert ParseOptions(fallback_charset=label).fallback_codec == codec

    @pytest.mark.parametrize(
        "label",
        ["x-nonsense", "", "utf-8", "us-ascii", "ibm-5348_P100-1997", "iso-2022-kr"],
    )
    def test_a_fallback_charset_not_read_here_or_read_as_utf8(self, label):
        with pytest.raises(ValueError, match="fallback_charset"):
            ParseOptions(fallback_charset=label)

    def test_default_singleton_is_a_parse_options_instance(self):
        assert isinstance(DEFAULT_PARSE_OPTIONS, ParseOptions)

    def test_is_frozen(self):
        """A caller that holds a ``ParseOptions`` instance cannot mutate
        it after construction. Defends against an accidental
        ``options.max_mime_parts = 5000`` leaking across other callers
        that share the same instance."""
        options = ParseOptions()
        with pytest.raises(FrozenInstanceError):
            options.max_mime_parts = 5000  # type: ignore[misc]

    def test_is_hashable(self):
        """Frozen + slots makes the instance hashable; callers can use
        it as a cache key (e.g. memoised ``parse_email``)."""
        assert hash(ParseOptions()) == hash(ParseOptions())
        assert hash(ParseOptions(max_mime_parts=5000)) != hash(ParseOptions())


class TestCustomOptionsOnParseEmail:
    """End-to-end: ``options=`` changes what the parser tolerates."""

    @staticmethod
    def _flat_multipart(n: int) -> bytes:
        """Build a ``multipart/mixed`` with ``n`` text/plain leaves."""
        parts = []
        for i in range(n):
            parts.append(b"--B\r\nContent-Type: text/plain\r\n\r\nx%d\r\n" % i)
        return (
            b"From: a@b.c\r\nTo: d@e.f\r\n"
            b'Content-Type: multipart/mixed; boundary="B"\r\n\r\n'
            + b"".join(parts)
            + b"--B--\r\n"
        )

    def test_default_caps_truncate_at_max_mime_parts(self):
        """Above the default 1000-part cap, the body-structure walk
        truncates."""
        raw = self._flat_multipart(1500)
        parsed = parse_email(raw, body_structure=True)

        def _count(node):
            if node is None:
                return 0
            c = 1
            for sub in node.get("subParts") or []:
                c += _count(sub)
            return c

        assert _count(parsed["bodyStructure"]) <= (
            DEFAULT_PARSE_OPTIONS.max_mime_parts + 5
        )

    def test_tighter_limits_truncate_earlier(self):
        """A 100-part cap truncates a 200-part input even though the
        default would have walked the whole tree."""
        raw = self._flat_multipart(200)
        tight = ParseOptions(max_mime_parts=100)
        parsed = parse_email(raw, body_structure=True, options=tight)

        def _count(node):
            if node is None:
                return 0
            c = 1
            for sub in node.get("subParts") or []:
                c += _count(sub)
            return c

        # Root + ~100 leaves + a few stubs.
        assert _count(parsed["bodyStructure"]) <= 110

    def test_wider_limits_accept_more_parts(self):
        """A 5000-part cap walks past the default 1000-part ceiling."""
        raw = self._flat_multipart(1500)
        wide = ParseOptions(max_mime_parts=5000)
        parsed = parse_email(raw, body_structure=True, options=wide)

        def _count(node):
            if node is None:
                return 0
            c = 1
            for sub in node.get("subParts") or []:
                c += _count(sub)
            return c

        # All 1500 leaves walked when the cap is well above the input
        # size; total is root + 1500.
        assert _count(parsed["bodyStructure"]) >= 1500

    @staticmethod
    def _nested_multipart(levels: int) -> bytes:
        """``levels`` nested ``multipart/mixed``, a text leaf at the bottom."""
        body = b"Content-Type: text/plain\r\n\r\ndeep\r\n"
        for level in reversed(range(levels)):
            # "L1" would begin "L10": one boundary may not begin another.
            boundary = b"L%d_" % level
            body = (
                b"Content-Type: multipart/mixed; boundary=" + boundary + b"\r\n\r\n"
                b"--" + boundary + b"\r\n" + body + b"\r\n--" + boundary + b"--\r\n"
            )
        return b"From: a@b.c\r\n" + body

    @staticmethod
    def _texts(parsed) -> list[str]:
        return [v["value"].strip() for v in parsed["bodyValues"].values()]

    def test_depth_past_rspamds_is_the_callers_choice(self):
        """The default stops where rspamd stops splitting; a caller may go
        deeper."""
        raw = self._nested_multipart(40)
        assert self._texts(parse_email(raw)) == []
        deep = ParseOptions(max_mime_nesting_depth=50)
        assert self._texts(parse_email(raw, options=deep)) == ["deep"]

    @pytest.mark.parametrize(("levels", "texts"), [(32, ["deep"]), (33, [])])
    def test_the_parts_of_the_deepest_multipart_split_are_kept(
        self, levels, texts, caplog
    ):
        """32 levels: the deepest, at depth 31, is split, so its text part
        is kept, in ``bodyStructure`` too. 33: the deepest is not split, and
        that is logged."""
        with caplog.at_level(logging.WARNING, logger="jmap_email.parser"):
            parsed = parse_email(
                self._nested_multipart(levels), body_structure=True, extensions=True
            )
        assert self._texts(parsed) == texts
        assert ("parts not read" in caplog.text) == (not texts)
        assert ("MimeNestingLimitDefect" in parsed["_ext"]["defects"]) == (not texts)
        node = parsed["bodyStructure"]
        while node["subParts"]:
            node = node["subParts"][0]
        assert (node["type"], node["size"] > 0) == (
            ("text/plain", True) if texts else ("multipart/mixed", False)
        )

    @pytest.mark.parametrize(("leaves", "dropped"), [(9, False), (10, True)])
    def test_parts_past_the_cap_are_logged(self, leaves, dropped, caplog):
        """The multipart and its 9 leaves fill a 10-part cap exactly."""
        with caplog.at_level(logging.WARNING, logger="jmap_email.parser"):
            parsed = parse_email(
                self._flat_multipart(leaves),
                options=ParseOptions(max_mime_parts=10),
                extensions=True,
            )
        assert len(parsed["textBody"]) == 9
        assert ("parts not read" in caplog.text) == dropped
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == dropped

    @staticmethod
    def _carrying(leaves: int, layers: list[bytes], epilogue: bytes = b"") -> bytes:
        """A text part after a message carrying ``leaves`` parts, wrapped
        in each of ``layers``, a part's header section, the last outside."""
        body = (
            b"Content-Type: multipart/mixed; boundary=in\n\n"
            + b"--in\n\nx\n" * leaves
            + b"--in--\n"
            + epilogue
        )
        for layer in layers:
            if b"base64" in layer:
                body = base64.encodebytes(body)
            body = (
                b"Content-Type: multipart/mixed; boundary=out\n\n--out\n"
                + layer
                + b"\n"
                + body
                + b"\n--out\nContent-Type: text/plain\n\nhttp://evil.test/\n--out--\n"
            )
        return b"From: a@x.test\n" + body

    @pytest.mark.parametrize(
        "layers",
        [
            [b"Content-Type: message/rfc822\n"],
            [b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n"],
            [
                b"Content-Type: application/octet-stream; name=x.eml\n"
                b"Content-Transfer-Encoding: base64\n"
            ],
            [
                b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n",
                b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n",
            ],
        ],
    )
    @pytest.mark.parametrize(("leaves", "hidden"), [(9000, False), (10050, True)])
    def test_parts_of_carried_messages_count_as_rspamd_counts_them(
        self, layers, leaves, hidden
    ):
        """rspamd parses a carried message and counts its parts with the
        others: past 10000 it scans none, the text part after it either."""
        parsed = parse_email(self._carrying(leaves, layers), extensions=True)
        assert [p["type"] for p in parsed["textBody"]] == ["text/plain"]
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == hidden

    @pytest.mark.parametrize(("leaves", "hidden"), [(9994, False), (9995, True)])
    def test_base64_damaged_at_its_end_counts_one_part_more(self, leaves, hidden):
        """Its last bytes may end one more part for rspamd. 9995 parts in
        base64 that reads alike are not enough (see above)."""
        raw = self._carrying(
            leaves,
            [b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n"],
            # Not a delimiter cut short, which is ambiguous.
            epilogue=b"the end\n",
        )
        head, _, tail = raw.partition(b"\n\n--out\nContent-Type: text/plain")
        cut = head.rstrip(b"=\n")[:-1]
        damaged = cut + b"\n\n--out\nContent-Type: text/plain" + tail
        parsed = parse_email(damaged, extensions=True)
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == hidden

    @pytest.mark.parametrize(
        "layer",
        [
            b"Content-Type: message/rfc822\nContent-Transfer-Encoding: x-uuencode\n",
            b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64;\n",
            b"Content-Type: application/octet-stream; name=x.eml\n"
            b"Content-Transfer-Encoding: (c) base64\n",
        ],
    )
    def test_a_carried_message_not_decoded_counts_as_the_limit(self, layer):
        """rspamd decodes these: what it counts in them is not known."""
        parsed = parse_email(self._carrying(1, [layer]), extensions=True)
        assert "MimePartLimitDefect" in parsed["_ext"]["defects"]

    def test_a_carried_message_taking_its_multiparts_base64_counts_as_the_limit(
        self,
    ):
        """rspamd decodes it with the base64 of the multipart it is in."""
        raw = (
            b"From: a@x.test\nContent-Type: multipart/mixed; boundary=out\n"
            b"Content-Transfer-Encoding: base64\n\n--out\n"
            b"Content-Type: message/rfc822\n\nRnJvbTogYUB4LnRlc3QKCng=\n--out--\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert "MimePartLimitDefect" in parsed["_ext"]["defects"]

    def test_carried_messages_in_base64_never_decode_to_the_cap(self):
        """Each layer of base64 is three quarters of the one around it."""
        layer = b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64\n"
        parsed = parse_email(self._carrying(100, [layer] * 30), extensions=True)
        assert "MimePartLimitDefect" not in parsed["_ext"]["defects"]

    @pytest.mark.parametrize(("layers", "reached"), [(3, False), (4, True)])
    def test_decoding_thrice_the_message_counts_as_the_limit(self, layers, reached):
        """Quoted-printable does not shrink: without a cap, each layer of
        carried messages would cost a pass over the whole message."""
        body = b"Content-Type: text/plain\n\n" + b"x\n" * 1000
        for i in range(layers):
            body = (
                b"Content-Type: multipart/mixed; boundary=b%d\n\n--b%d\n" % (i, i)
                + b"Content-Type: message/rfc822\n"
                + b"Content-Transfer-Encoding: quoted-printable\n\n"
                + binascii.b2a_qp(body)
                + b"\n--b%d--\n" % i
            )
        parsed = parse_email(b"From: a@x.test\n" + body, extensions=True)
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == reached

    @pytest.mark.parametrize(
        ("body", "reached"),
        [(b"From: a@x.test\n\nx=\n", False), (b"From: a@x.test\n\nx=ZZ\n", True)],
    )
    def test_damaged_quoted_printable_counts_as_the_limit(self, body, reached):
        """Decoders read it each their own way: what rspamd counts in it
        is not known."""
        raw = (
            b"From: a@x.test\nContent-Type: message/rfc822\n"
            b"Content-Transfer-Encoding: quoted-printable\n\n" + body
        )
        parsed = parse_email(raw, extensions=True)
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == reached

    @pytest.mark.parametrize(
        "part",
        [
            # Read by 4.3.4 as other readers delimit it, 17 times at most.
            MESSAGE + b"Content-Type: multipart/mixed; boundary=z\n\n"
            b"--z\n\nhi\n--zx\n" + MANY,
            MESSAGE + b"Content-Type: multipart/mixed; boundary=IN\n\n--IN\n\nx\n%s",
            # A boundary not read here.
            MESSAGE + b"Content-Type: multipart/mixed\n\n%s",
            MESSAGE + b"Content-Type: multipart/mixed; boundary*=us-ascii''in\n\n%s",
            MESSAGE + b'Content-Type: multipart/mixed; boundary="=?utf-8?Q?in?="\n\n%s',
            # A Content-Type, or a header section, not read here.
            b"Content-Type: multipart/mixed; boundary=in;;\n\n%s",
            b"Content-Type: multipart/mixed; boundary=in\nno field\n\n%s",
            b"Content-Type: message/rfc822;;\n\n" + MANY,
            MESSAGE + b"X: a\rContent-Type: multipart/mixed; boundary=in\n\n%s",
            MESSAGE + b" X: a\nContent-Type: multipart/mixed; boundary=in\n\n%s",
            MESSAGE + b"X: a\n" * 1000 + MANY,
            # A name ending in .eml not read here.
            b"Content-Disposition: attachment; filename=a[1].eml\n\n" + MANY,
            b"Content-Disposition: attachment; x; filename=a.eml\n\n" + MANY,
            b"Content-Disposition: attachment; filename*=x-bogus''a.eml\n\n" + MANY,
        ],
    )
    def test_parts_rspamd_may_read_otherwise_count(self, part):
        """rspamd 4.3.4 reads 10000 parts in each (checked with rspamadm), and
        none after them; we show the text part after it."""
        flags = []
        for leaves in (12000, 5):
            body = part.replace(b"%s", b"--in\n\nx\n" * leaves + b"--in--\n")
            raw = (
                b"From: a@x.test\nContent-Type: multipart/mixed; boundary=OUT\n\n"
                b"--OUT\n" + body + b"\n--OUT\n\nhttp://evil.test/\n--OUT--\n"
            )
            parsed = parse_email(raw, extensions=True, body_values=False)
            assert parsed["textBody"][-1]["content"] == "http://evil.test/"
            flags.append("MimePartLimitDefect" in parsed["_ext"]["defects"])
        assert flags == [True, False]

    @pytest.mark.parametrize(("leaves", "reached"), [(5000, True), (500, False)])
    def test_parts_not_read_of_a_digest_are_messages(self, leaves, reached):
        """rspamd reads two parts in each: 5000 are 10000."""
        raw = (
            b"From: a@x.test\n" + MESSAGE + b"Content-Type: multipart/digest;"
            b" boundary=in\n\n" + b"--in\nno field\n\nx\n" * leaves + b"--in--\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == reached

    @pytest.mark.parametrize(
        ("inner", "reached"),
        [
            (b"Content-Type: message/rfc822\nContent-Transfer-Encoding: base64", True),
            (b"Content-Type: message/rfc822\nContent-Transfer-Encoding: 7bit", False),
            (b"Content-Type: image/png\nContent-Transfer-Encoding: base64", False),
        ],
    )
    def test_an_encoded_message_in_what_is_split_otherwise(self, inner, reached):
        """The parts it holds cannot be counted."""
        raw = (
            b"From: a@x.test\nContent-Type: message/rfc822\n\n"
            b"Content-Type: multipart/mixed\n\n--in\n" + inner + b"\n\neA==\n--in--\n"
        )
        parsed = parse_email(raw, extensions=True)
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) == reached

    def test_a_file_whose_name_is_not_read_is_no_message(self):
        """It may be one named ``*.eml``: its content tells how many parts."""
        data = b"%PDF-1.7\r\n" + bytes(range(256)) * 4000 + b"\n--a\n\n--b\n"
        raw = (
            b"From: a@x.test\nContent-Type: application/pdf\n"
            b"Content-Disposition: attachment; filename=my report.pdf\n"
            b"Content-Transfer-Encoding: base64\n\n" + base64.encodebytes(data)
        )
        parsed = parse_email(raw, extensions=True)
        assert "MimePartLimitDefect" not in parsed["_ext"]["defects"]

    def test_parts_past_5000_are_the_callers_choice(self):
        raw = self._flat_multipart(6000)
        parsed = parse_email(raw, options=ParseOptions(max_mime_parts=7000))
        assert len(parsed["textBody"]) == 6000

    @pytest.mark.parametrize(("fields", "read"), [(10, True), (11, False)])
    def test_header_fields_past_the_cap_reject_the_message(self, fields, read):
        raw = b"From: a@b.c\r\n" + b"X: y\r\n z\r\n" * (fields - 1) + b"\r\nbody\r\n"
        parsed = parse_email(raw, options=ParseOptions(max_header_fields=10))
        assert (parsed is not None) is read

    @pytest.mark.parametrize(("fields", "read"), [(10, True), (11, False)])
    def test_part_header_fields_past_the_cap_are_not_read(self, fields, read):
        raw = (
            b"From: a@b.c\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n"
            + b"Content-Type: text/plain\r\n"
            + b"X: y\r\n z\r\n" * (fields - 1)
            + b"\r\nbody\r\n--b--\r\n"
        )
        parsed = parse_email(
            raw, extensions=True, options=ParseOptions(max_header_fields=10)
        )
        assert ("MalformedPartHeaderDefect" not in parsed["_ext"]["defects"]) is read
        assert ([b["type"] for b in parsed["textBody"]] == ["text/plain"]) is read

    # The ``Content-*`` values below: 26 octets for the message, 10 for each
    # of its two parts.
    @pytest.mark.parametrize(
        ("cap", "types"),
        [
            (46, ["text/plain", "text/plain"]),
            (45, ["text/plain", "application/octet-stream"]),
            (35, ["application/octet-stream", "application/octet-stream"]),
            (25, None),
        ],
    )
    def test_mime_fields_share_one_budget(self, cap, types):
        raw = (
            b"From: a@b.c\r\nMIME-Version: 1.0\r\nX-Other: not counted\r\n"
            b"Content-Type: multipart/mixed;boundary=b\r\n\r\n"
            + b"--b\r\nX-Other: not counted\r\ncontent-type: text/plain\r\n\r\nx\r\n"
            * 2
            + b"--b--\r\n"
        )
        parsed = parse_email(
            raw,
            extensions=True,
            body_structure=True,
            options=ParseOptions(max_mime_header_bytes=cap),
        )
        if types is None:
            assert parsed is None
            return
        assert [p["type"] for p in parsed["bodyStructure"]["subParts"]] == types
        limited = "application/octet-stream" in types
        for defect in ("MimeHeaderLimitDefect", "MalformedPartHeaderDefect"):
            assert (defect in parsed["_ext"]["defects"]) is limited

    @pytest.mark.parametrize(("cap", "limited"), [(24, False), (23, True)])
    def test_a_carried_message_shares_the_budget_of_the_message(self, cap, limited):
        """14 octets for the message, 10 for the one it carries."""
        raw = (
            b"From: a@b.c\r\nContent-Type: message/rfc822\r\n\r\n"
            b"From: d@e.f\r\nContent-Type: text/plain\r\n\r\nx\r\n"
        )
        parsed = parse_email(
            raw, extensions=True, options=ParseOptions(max_mime_header_bytes=cap)
        )
        assert ("MimePartLimitDefect" in parsed["_ext"]["defects"]) is limited

    def test_default_cap_rejects_an_over_long_header_value(self):
        """Rejected, not truncated: there is no safe cut point for an
        arbitrary field, and a shortened one still looks well-formed."""
        cap = DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        huge = b"x" * (cap + 1000)
        raw = b"From: a@b.c\r\nTo: d@e.f\r\nX-Big: " + huge + b"\r\n\r\nbody\r\n"
        assert parse_email(raw) is None

    def test_value_at_the_cap_still_parses(self):
        """The cap is a ceiling, not an off-by-one rejection."""
        cap = DEFAULT_PARSE_OPTIONS.max_header_value_bytes
        raw = b"From: a@b.c\r\nX-Big: " + (b"x" * (cap - 10)) + b"\r\n\r\nbody\r\n"
        assert parse_email(raw) is not None

    def test_tighter_header_cap_rejects_smaller(self):
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\n"
            b"X-Med: " + (b"y" * 10000) + b"\r\n"
            b"\r\nbody\r\n"
        )
        tight = ParseOptions(max_header_value_bytes=500)
        assert parse_email(raw, options=tight) is None
        assert parse_email(raw) is not None  # unchanged under the default

    def test_header_cap_counts_the_wire_octets(self):
        """A byte that is not UTF-8 is one octet, not the three of its U+FFFD."""
        raw = b"From: a@b.c\r\nSubject: abc\xe9\r\n\r\nbody\r\n"
        parsed = parse_email(raw, options=ParseOptions(max_header_value_bytes=5))
        assert parsed is not None
        assert parsed["subject"] == "abc\N{REPLACEMENT CHARACTER}"


class TestPreviewCap:
    """``max_preview_chars`` bounds the server-set ``preview`` excerpt."""

    @staticmethod
    def _with_body(body: str) -> bytes:
        return (
            b"From: a@b.c\r\nTo: d@e.f\r\nContent-Type: text/plain\r\n\r\n"
            + body.encode()
        )

    # A run with no space at the 140/256 boundary, so truncation lands
    # mid-token and ``preview_text``'s trailing ``rstrip`` is a no-op —
    # keeps the length assertions exact.
    _LONG_BODY = "abcdefghij" * 100

    def test_default_caps_preview_at_256(self):
        """A 1000-char body yields a 256-char preview under the default
        cap."""
        parsed = parse_email(self._with_body(self._LONG_BODY))
        assert len(parsed["preview"]) == 256

    def test_tighter_cap_truncates_preview_earlier(self):
        """A 140-char cap (the Messages list-view snippet length)
        truncates a body the default would have kept to 256."""
        tight = ParseOptions(max_preview_chars=140)
        parsed = parse_email(self._with_body(self._LONG_BODY), options=tight)
        assert len(parsed["preview"]) == 140

    def test_short_body_is_unaffected_by_cap(self):
        """A body under the cap passes through whole (minus whitespace
        normalisation) regardless of the ceiling."""
        parsed = parse_email(self._with_body("hi there"), options=ParseOptions())
        assert parsed["preview"] == "hi there"

    def test_default_scan_cap_is_128kib(self):
        assert ParseOptions().max_preview_scan_bytes == 128 * 1024

    def test_scan_cap_bounds_the_preview_source(self):
        """Body text past ``max_preview_scan_bytes`` is not scanned, so it
        can't appear in the preview — the DoS bound, end-to-end."""
        body = "<span></span>" * 200 + "TAIL_TEXT"
        tight = ParseOptions(max_preview_scan_bytes=100)
        parsed = parse_email(self._with_body(body), options=tight)
        assert "TAIL_TEXT" not in parsed["preview"]


class TestCustomOptionsOnParseAddresses:
    """``parse_addresses`` accepts the same ``options=`` knob."""

    def test_default_caps_truncate_long_list(self):
        addresses = ", ".join(f"u{i}@example.com" for i in range(20_000))
        result = parse_addresses(addresses)
        # Truncation happens silently; final entry list may be capped.
        assert len(result) < 20_000

    def test_tighter_address_cap_yields_fewer_entries(self):
        addresses = ", ".join(f"u{i}@example.com" for i in range(1_000))
        tight = ParseOptions(max_address_list_bytes=200)
        result = parse_addresses(addresses, options=tight)
        # 200 bytes of address-list text only fits a handful of entries.
        assert len(result) < 20

    def test_address_cap_counts_bytes(self):
        """24 characters, 26 bytes in UTF-8."""
        tight = ParseOptions(max_address_list_bytes=24)
        value = "é@x.example, à@x.example"
        assert parse_addresses(value, options=tight) == [("", "é@x.example")]
        assert len(parse_addresses(value, options=ParseOptions())) == 2

    def test_lone_surrogate_from_a_caller_is_counted_and_cut(self):
        tight = ParseOptions(max_address_list_bytes=16)
        value = "a@x.example, \ud800b@x.example"
        assert parse_addresses(value, options=tight) == [("", "a@x.example")]

    def test_address_cap_counts_the_bytes_of_repeated_fields(self):
        """Repeated To fields are joined, then capped: 23 characters, 25
        bytes."""
        raw = "From: a@b.c\r\nTo: é@x.example\r\nTo: à@x.example\r\n\r\nx\r\n"
        parsed = parse_email(
            raw.encode(),
            options=ParseOptions(max_address_list_bytes=23),
            extensions=True,
        )
        assert [a["email"] for a in parsed["to"]] == ["é@x.example"]
        assert "AddressListTruncatedDefect" in parsed["_ext"]["defects"]

    def test_address_cap_counts_the_wire_octets(self):
        """Two To fields that fit on the wire, a byte that is not UTF-8 in
        the first: it counts as one octet, not three."""
        raw = b"From: a@b.c\r\nTo: \xe9 <a@x.example>\r\nTo: b@x.example\r\n\r\nx\r\n"
        parsed = parse_email(raw, options=ParseOptions(max_address_list_bytes=26))
        assert [a["email"] for a in parsed["to"]] == ["a@x.example", "b@x.example"]


class TestNoCrossCallContamination:
    """Threads / sequential calls with different ``options=`` must not
    leak state across each other — this is the entire reason the
    library exposes per-call options rather than mutable module
    globals."""

    def test_sequential_calls_do_not_leak(self):
        raw_small = TestCustomOptionsOnParseEmail._flat_multipart(50)
        raw_big = TestCustomOptionsOnParseEmail._flat_multipart(1500)

        tight = ParseOptions(max_mime_parts=10)
        wide = ParseOptions(max_mime_parts=5000)

        # Tight then wide.
        a = parse_email(raw_small, body_structure=True, options=tight)
        b = parse_email(raw_big, body_structure=True, options=wide)

        def _count(node):
            if node is None:
                return 0
            c = 1
            for sub in node.get("subParts") or []:
                c += _count(sub)
            return c

        assert _count(a["bodyStructure"]) <= 15
        assert _count(b["bodyStructure"]) >= 1500

        # Reverse order — wide then tight. The default singleton's
        # state never changes, so the second call still applies its
        # own cap.
        c = parse_email(raw_big, body_structure=True, options=wide)
        d = parse_email(raw_small, body_structure=True, options=tight)
        assert _count(c["bodyStructure"]) >= 1500
        assert _count(d["bodyStructure"]) <= 15

    def test_concurrent_calls_do_not_interfere(self):
        """Two threads parsing with different caps simultaneously must
        each see only their own cap.

        Pins the absence of a shared mutable cap variable.
        """
        raw_big = TestCustomOptionsOnParseEmail._flat_multipart(1500)

        tight = ParseOptions(max_mime_parts=10)
        wide = ParseOptions(max_mime_parts=5000)

        results: dict[str, int] = {}

        def _count(node):
            if node is None:
                return 0
            c = 1
            for sub in node.get("subParts") or []:
                c += _count(sub)
            return c

        def _go(name: str, options: ParseOptions) -> None:
            parsed = parse_email(raw_big, body_structure=True, options=options)
            results[name] = _count(parsed["bodyStructure"])

        threads = []
        for _ in range(4):
            t1 = threading.Thread(target=_go, args=("tight", tight))
            t2 = threading.Thread(target=_go, args=("wide", wide))
            threads.extend([t1, t2])
        for t in threads:
            t.start()
        for t in threads:
            t.join()

        # Whichever thread wrote ``results["tight"]`` last still sees
        # the tight cap; same for wide.
        assert results["tight"] <= 15
        assert results["wide"] >= 1500


if __name__ == "__main__":
    pytest.main()
