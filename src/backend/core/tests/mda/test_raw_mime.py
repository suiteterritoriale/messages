"""Tests for ``core.mda.raw_mime.remove_return_path``."""

# pylint: disable=missing-function-docstring

import pytest

from core.mda.raw_mime import remove_return_path

BODY = b"\r\nThis is the body.\r\nReturn-Path: <in@body>\r\n"


@pytest.mark.parametrize(
    ("head", "kept"),
    [
        (b"Return-Path: <x@y>\r\nFrom: a@b\r\n", b"From: a@b\r\n"),
        (b"From: a@b\r\nreturn-PATH: <x@y>\r\n", b"From: a@b\r\n"),
        # White space before the colon is read (RFC 5322 §4.5).
        (b"Return-Path \t: <x@y>\r\nFrom: a@b\r\n", b"From: a@b\r\n"),
        # Its folded lines go with it, those of other fields stay.
        (
            b"Subject: a\r\n b\r\nReturn-Path: <x@\r\n y>\r\n\t.z\r\nFrom: a@b\r\n",
            b"Subject: a\r\n b\r\nFrom: a@b\r\n",
        ),
        (b"Return-Path: <x@y>\r\nReturn-Path: <z@y>\r\n", b""),
        # A fold before any field is kept, as the parser reads it.
        (b" folded\r\nReturn-Path: <x@y>\r\n", b" folded\r\n"),
    ],
)
def test_return_path_is_removed(head, kept):
    assert remove_return_path(head + BODY) == kept + BODY


@pytest.mark.parametrize(
    "raw",
    [
        b"From: a@b\r\nSubject: return-path: <x>\r\nReturn-Paths: k\r\n" + BODY,
        # The parser ends the header section at a line that is no field.
        b"From: a@b\r\nnot a field\r\nReturn-Path: <x@y>\r\n" + BODY,
        b"From x@y Mon Jan  1 00:00:00 2026\r\nReturn-Path: <x@y>\r\n" + BODY,
        b"\r\nReturn-Path: <x@y>\r\n" + BODY,
        # A lone CR is a space to the parser: the field stays, and two
        # Return-Path fields are refused.
        b"Return-Path\r: <x@y>\r\n" + BODY,
        # No CRLF CRLF, or a bare LF before it: no header section to trust.
        b"Return-Path: <x@y>\r\nFrom: a@b\r\n",
        b"Return-Path: <x@y>\nFrom: a@b\n\nbody\r\n\r\nx\r\n",
        b"",
    ],
)
def test_otherwise_nothing_changes(raw):
    assert remove_return_path(raw) is raw
