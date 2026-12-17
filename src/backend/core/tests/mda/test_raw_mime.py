"""Tests for ``core.mda.raw_mime.remove_mime_headers``."""

# pylint: disable=missing-function-docstring

import pytest

from core.mda.raw_mime import remove_mime_headers


class TestRemoveMimeHeaders:
    """Strip selected headers from raw MIME bytes byte-faithfully."""

    BASE_HEAD = (
        b"Received: from mta.example.com (mta.example.com [10.0.0.1])\r\n"
        b"\tby relay.example.com with SMTP id abc123\r\n"
        b"From: sender@example.com\r\n"
        b"To: rcpt@example.com\r\n"
        b"Subject: Hi\r\n"
    )
    BODY = b"\r\n\r\nThis is the body.\r\n"

    # --- Empty filters -----------------------------------------------------

    def test_no_names_returns_input_unchanged(self):
        raw = self.BASE_HEAD + self.BODY
        assert remove_mime_headers(raw, names=[]) is raw

    def test_no_match_returns_input_unchanged(self):
        raw = self.BASE_HEAD + self.BODY
        out = remove_mime_headers(raw, names=["x-also-no"])
        assert out is raw

    # --- Name matching -----------------------------------------------------

    def test_exact_name_match(self):
        raw = b"From: a@b\r\nX-Custom: value\r\nSubject: hi\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["X-Custom"])
        assert b"X-Custom" not in out
        assert b"From: a@b" in out
        assert b"Subject: hi" in out

    def test_exact_name_case_insensitive(self):
        raw = b"X-CuStOm: value\r\nFrom: a@b\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["x-custom"])
        assert b"X-CuStOm" not in out

    def test_exact_name_does_not_match_prefix(self):
        """``names=['x-foo']`` must not strip ``x-foo-bar``."""
        raw = b"X-Foo-Bar: keep\r\nX-Foo: drop\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["x-foo"])
        assert b"X-Foo-Bar: keep" in out
        assert b"X-Foo: drop" not in out

    @pytest.mark.parametrize("sep", [b" :", b"\t:", b"  :"])
    def test_white_space_before_the_colon_still_matches(self, sep):
        """jmap_email reads "Return-Path : x" as a Return-Path (RFC 5322
        §4.5), so the stripper must too."""
        raw = b"Return-Path" + sep + b" <forged@x>\r\nFrom: a@b\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["return-path"])
        assert out == b"From: a@b\r\n" + self.BODY

    def test_multiple_names(self):
        raw = b"X-A: 1\r\nX-B: 2\r\nX-C: 3\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["X-A", "X-C"])
        assert b"X-A:" not in out
        assert b"X-C:" not in out
        assert b"X-B: 2" in out

    def test_prefix_match(self):
        raw = (
            b"X-StMsg-Sender-Auth: pass\r\n\tfolded\r\nx-stmsg-a : 1\r\nX-StMsgs: k\r\n"
        )
        out = remove_mime_headers(raw + self.BODY, names=[], prefixes=["X-StMsg-"])
        assert out == b"X-StMsgs: k\r\n" + self.BODY

    def test_name_does_not_match_value_substring(self):
        """Names match header NAMES only, never values."""
        raw = b"Subject: return-path: <x>\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["return-path"])
        assert out is raw

    # --- Folding (RFC 5322 §2.2.3) ----------------------------------------

    def test_folded_target_header_dropped_completely(self):
        raw = (
            b"Return-Path: <evil@\r\n"
            b" some.very.long.domain\r\n"
            b"\t.example>\r\n"
            b"From: a@b\r\n" + self.BODY
        )
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"evil@" not in out
        assert b"some.very.long.domain" not in out
        assert b".example>" not in out
        assert b"From: a@b" in out

    def test_folded_unrelated_header_preserved(self):
        raw = (
            b"Subject: a very long\r\n"
            b" subject line with\r\n"
            b"\tmultiple folds\r\n"
            b"Return-Path: <x@y>\r\n" + self.BODY
        )
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"a very long" in out
        assert b" subject line with" in out
        assert b"\tmultiple folds" in out
        assert b"Return-Path" not in out

    def test_continuation_after_drop_then_real_header(self):
        """A real header following a dropped folded header is preserved."""
        raw = b"Return-Path: <a>\r\n continued\r\nReal-Header: kept\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"Return-Path" not in out
        assert b"continued" not in out
        assert b"Real-Header: kept" in out

    # --- Line endings ------------------------------------------------------

    def test_lf_only_line_endings(self):
        raw = b"Return-Path: <x@y>\nFrom: a@b\n\nbody"
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"Return-Path" not in out
        assert b"From: a@b" in out
        assert out.endswith(b"\n\nbody")

    # --- Body / boundary semantics ----------------------------------------

    def test_body_left_byte_identical(self):
        body = b"\r\n\r\nLine1\r\nReturn-Path: looks like a header but it's body\r\n"
        raw = b"From: a@b\r\nReturn-Path: <x@y>\r\n" + body
        out = remove_mime_headers(raw, names=["return-path"])
        assert out.endswith(body)
        head = out.split(b"\r\n\r\n", 1)[0]
        assert b"Return-Path" not in head

    def test_retained_headers_byte_identical(self):
        raw = self.BASE_HEAD + b"Return-Path: <x@y>\r\n" + self.BODY
        out = remove_mime_headers(raw, names=["return-path"])
        for line in self.BASE_HEAD.splitlines(keepends=True):
            assert line in out

    def test_no_body_separator(self):
        raw = b"Return-Path: <x@y>\r\nFrom: a@b\r\n"
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"Return-Path" not in out
        assert b"From: a@b" in out

    def test_empty_input(self):
        assert remove_mime_headers(b"", names=["return-path"]) == b""

    # --- Malformed input ---------------------------------------------------

    def test_malformed_line_without_colon_preserved(self):
        raw = (
            b"From: a@b\r\n"
            b"some-malformed-line-no-colon\r\n"
            b"Return-Path: <x@y>\r\n" + self.BODY
        )
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"some-malformed-line-no-colon" in out
        assert b"Return-Path" not in out

    def test_malformed_line_resets_drop_state(self):
        """A non-continuation line clears any in-progress drop, even if malformed."""
        raw = (
            b"Return-Path: <a>\r\n"
            b"malformed-without-colon\r\n"
            b" indented-after-malformed\r\n" + self.BODY
        )
        out = remove_mime_headers(raw, names=["return-path"])
        assert b"Return-Path" not in out
        assert b"malformed-without-colon" in out
        # The indented line is a continuation of the malformed line: kept.
        assert b" indented-after-malformed" in out


if __name__ == "__main__":
    pytest.main()
