"""Tests for ``core.mda.raw_mime.remove_return_path``."""

# pylint: disable=missing-function-docstring

import os

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from jmap_email import parse_email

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
        # The parser skips an mbox line or one that is no field, with the
        # folds under it: they are kept.
        (
            b"From x@y Mon Jan  1 00:00:00 2026\r\nReturn-Path: <x@y>\r\n",
            b"From x@y Mon Jan  1 00:00:00 2026\r\n",
        ),
        (
            b"Return-Path: <x@y>\r\nFrom x@y Mon\r\n z\r\nFrom: a@b\r\n",
            b"From x@y Mon\r\n z\r\nFrom: a@b\r\n",
        ),
        (
            b"From: a@b\r\nnot a field\r\n z\r\nReturn-Path: <x@y>\r\n",
            b"From: a@b\r\nnot a field\r\n z\r\n",
        ),
        # A lone CR is a space: a line starting with one is folded.
        (b"Return-Path: <x@y>\r\n\rX: y\r\nFrom: a@b\r\n", b"From: a@b\r\n"),
        (b"Return-Path\r: <x@y>\r\nFrom: a@b\r\n", b"From: a@b\r\n"),
        (b"Return-Path: <x@y>\r\r\nFrom: a@b\r\n", b"From: a@b\r\n"),
    ],
)
def test_return_path_is_removed(head, kept):
    assert remove_return_path(head + BODY) == kept + BODY


@pytest.mark.parametrize(
    ("raw", "kept"),
    [
        (b"Return-Path: <x@y>\r\nFrom: a@b\r\n", b"From: a@b\r\n"),
        (b"From: a@b\r\nReturn-Path: <x@y>", b"From: a@b\r\n"),
        (b"Return-Path: <x@y>\r\n", b""),
    ],
)
def test_a_message_with_no_body_has_it_removed(raw, kept):
    assert remove_return_path(raw) == kept


@pytest.mark.parametrize(
    "raw",
    [
        b"From: a@b\r\nSubject: return-path: <x>\r\nReturn-Paths: k\r\n" + BODY,
        b"\r\nReturn-Path: <x@y>\r\n" + BODY,
        # A bare LF in the header section: nothing removed.
        b"Return-Path: <x@y>\nFrom: a@b\n\nbody\r\n\r\nx\r\n",
        b"From: a@b\r\nReturn-Path: <x@y>\r\nX: a\nb\r\n" + BODY,
        b"",
    ],
)
def test_otherwise_nothing_changes(raw):
    assert remove_return_path(raw) is raw


_LINES = [
    b"Return-Path: <x@y>",
    b"return-path \t:<z@y>",
    b"Return-Path\r: <q@y>",
    b"From: a@b",
    b"Subject: s\rReturn-Path: <s@y>",
    b"From x@y Mon Jan  1 00:00:00 2026",
    b"From : c@d",
    b" folded",
    b"\tfolded",
    b"\rReturn-Path: <f@y>",
    b"not a field",
    b"X: a\nReturn-Path: <lf@y>",
    b"",
]


def _without_return_path(value):
    """``value`` with no Return-Path in any of its header lists."""
    if isinstance(value, dict):
        if str(value.get("name")).lower() == "return-path":
            return None
        return {key: _without_return_path(item) for key, item in value.items()}
    if isinstance(value, list):
        return [item for item in map(_without_return_path, value) if item is not None]
    return value


def _parsed(raw):
    # After the trace field written on delivery, as stored.
    return _without_return_path(parse_email(b"Received: x\r\n" + raw))


@settings(max_examples=int(os.environ.get("FUZZ_EXAMPLES", "500")), deadline=None)
@given(
    lines=st.lists(st.sampled_from(_LINES), max_size=12),
    ending=st.sampled_from([b"", b"\r\n", b"\r\n\r\nReturn-Path: <in@body>\r\n"]),
)
def test_the_parser_reads_the_same_message_less_its_return_path(lines, ending):
    raw = b"\r\n".join(lines) + ending
    out = remove_return_path(raw)
    assert _parsed(out) == _parsed(raw)
    trace = b"Received: x\r\n"
    if out is not raw:
        assert _parsed(out) == parse_email(trace + out)
    elif _parsed(raw) != parse_email(trace + raw):
        # Left only when a bare LF is in the way.
        assert b"\n" in raw.replace(b"\r\n", b"")
