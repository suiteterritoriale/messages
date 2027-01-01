"""Inputs that have crashed or stalled other MIME parsers.

Each payload below is taken from a published defect in another parser
(CPython's ``email`` package, Dovecot, Haraka, Stalwart, Exim, Apache
James). The inbound MTA forwards message bytes untouched, so this parser is
the first thing to read them: whatever a sender puts in a message, parsing
has to end, in bounded time, with a parsed message or ``None``.

A message that raised here instead would be a poison message: the MDA
answers 5xx, the MTA defers, and the sender redelivers the same bytes until
its queue expires.
"""

import base64
import signal
import sys
import time
import tracemalloc

import pytest

from jmap_email import DEFAULT_PARSE_OPTIONS, compose_email, parse_email

# Generous for a CI machine, and still far below "pins a worker".
TIME_LIMIT = 20.0

HEAD = b"From: a@example.com\r\nTo: b@example.com\r\nSubject: s\r\n"


def _nested_multipart(depth: int) -> bytes:
    """``depth`` multipart/mixed parts, each inside the previous one."""
    out = [HEAD]
    for level in range(depth):
        out.append(
            f'Content-Type: multipart/mixed; boundary="b{level}"\r\n\r\n--b{level}\r\n'.encode()
        )
    out.append(b"Content-Type: text/plain\r\n\r\ndeep\r\n")
    for level in reversed(range(depth)):
        out.append(f"--b{level}--\r\n".encode())
    return b"".join(out)


def _nested_rfc822(depth: int) -> bytes:
    """``depth`` message/rfc822 parts, each holding the next."""
    return (
        HEAD
        + b"Content-Type: message/rfc822\r\n\r\n" * depth
        + b"Subject: x\r\n\r\nbody\r\n"
    )


def _siblings(count: int) -> bytes:
    part = b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n"
    return (
        HEAD
        + b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        + part * count
        + b"--b--\r\n"
    )


PAYLOADS = {
    # Dovecot CVE-2020-12100, Postfix mime_nesting_limit, CPython gh-151857:
    # RecursionError in the stdlib parser from about 500 levels.
    "nested multipart x2000": _nested_multipart(2000),
    "nested multipart x150": _nested_multipart(150),
    "nested message/rfc822 x2000": _nested_rfc822(2000),
    "nested message/rfc822 x150": _nested_rfc822(150),
    "100,000 sibling parts": _siblings(100_000),
    # Stalwart CVE-2026-26312: a part whose boundary is its parent's.
    "child reuses the parent boundary": HEAD
    + b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\n'
    + b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n--b\r\n'
    + b"Content-Type: text/plain\r\n\r\nx\r\n--b--\r\n--b--\r\n",
    # CPython: IndexError on malformed RFC 2231 parameters.
    "name*= with a lone quote": HEAD
    + b'Content-Type: text/plain; name*="\'"\r\n\r\nx\r\n',
    "name*= with an empty value": HEAD
    + b"Content-Type: text/plain; name*=\"us-ascii''\"\r\n\r\nx\r\n",
    "bare name*": HEAD + b"Content-Type: text/plain; name*\r\n\r\nx\r\n",
    # Haraka GHSA-6f4j-gpc2-6p2g, CPython gh-136063: quadratic parameter parsing.
    "100 kB of RFC 2231 segments": HEAD
    + b"Content-Type: text/plain; "
    + b"; ".join(b"a*%d*=x" % i for i in range(12_000))
    + b"\r\n\r\nx\r\n",
    "10,000 filename*N parts": HEAD
    + b"Content-Disposition: attachment;\r\n "
    + b";\r\n ".join(b'filename*%d="x"' % i for i in range(10_000))
    + b"\r\n\r\nx\r\n",
    # Exim CVE-2024-39929: a file name split across continuations.
    "filename split across continuations": HEAD
    + b'Content-Disposition: attachment; filename*0="a.e"; filename*1="xe"\r\n\r\nx\r\n',
    "filename and filename* disagree": HEAD
    + b"Content-Disposition: attachment; filename=\"a.txt\"; filename*=utf-8''b.exe\r\n\r\nx\r\n",
    # CPython CVE-2023-36632 and the address-list IndexError.
    "From with 3,000 open parentheses": b"From: "
    + b"(" * 3000
    + b"\r\nSubject: s\r\n\r\nx\r\n",
    "To ending in an open quote": b'From: a@example.com\r\nTo: a@b.c, <, "\r\n\r\nx\r\n',
    # Dovecot CVE-2024-23184: quadratic on a long address list.
    "To with 70,000 addresses": b"From: a@example.com\r\nTo: "
    + b", ".join(b"u%d@example.com" % i for i in range(70_000))
    + b"\r\n\r\nx\r\n",
    "200,000 To headers": b"From: a@example.com\r\n"
    + b"To: u@example.com\r\n" * 200_000
    + b"\r\nx\r\n",
    "100,000 distinct header names": b"From: a@example.com\r\n"
    + b"".join(b"X-H%d: v\r\n" % i for i in range(100_000))
    + b"\r\nx\r\n",
    # Exim CVE-2020-28020: a header made only of continuation lines.
    "5 MB of continuation lines": b"Subject: s\r\n"
    + b" \r\n" * 1_700_000
    + b"\r\nx\r\n",
    "one 5 MB header line": b"Subject: " + b"a" * 5_000_000 + b"\r\n\r\nx\r\n",
    "100 kB of encoded-words": b"Subject: "
    + b"=?utf-8?b?YWJj?= " * 6_000
    + b"\r\n\r\nx\r\n",
    # CVE-2024-6923: an encoded-word that decodes to a line break.
    "encoded-word holding a newline": b"Subject: =?utf-8?B?Zm9vCkJjYzogeEB5?=\r\nFrom: a@example.com\r\n\r\nx\r\n",
    # Haraka CVE-2026-34752 and friends: odd header names.
    "header named __proto__": b"__proto__: x\r\n__class__: y\r\nFrom: a@example.com\r\n\r\nx\r\n",
    "empty and spaced header names": b": x\r\nFrom : a@example.com\r\nSub ject: y\r\n\r\nx\r\n",
    "two From headers": b"From: a@legit.example\r\nFrom: b@evil.example\r\n\r\nx\r\n",
    "Content-Type twice, two boundaries": HEAD
    + b'Content-Type: multipart/mixed; boundary="a"\r\n'
    + b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
    + b"--a\r\n\r\none\r\n--a--\r\n--b\r\n\r\ntwo\r\n--b--\r\n",
    "no headers, no blank line": b"just some text with no structure at all",
    "empty": b"",
    "only NUL bytes": b"\x00" * 100_000,
    "a megabyte of random-looking binary": bytes(range(256)) * 4096,
}


@pytest.mark.parametrize("name", list(PAYLOADS))
def test_parsing_ends_with_a_message_or_none(name):
    raw = PAYLOADS[name]

    fired = []

    def stalled(*_):
        fired.append(True)
        raise TimeoutError(f"still parsing {len(raw)} bytes after {TIME_LIMIT:.0f} s")

    # An alarm, so that a parser that never returns fails here instead of
    # hanging the run.
    previous = signal.signal(signal.SIGALRM, stalled)
    signal.setitimer(signal.ITIMER_REAL, TIME_LIMIT)
    try:
        parsed = parse_email(raw)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)

    # Also when the parser caught the interruption as one more bad input.
    assert not fired, f"still parsing {len(raw)} bytes after {TIME_LIMIT:.0f} s"
    assert parsed is None or isinstance(parsed, dict), type(parsed)


def test_nested_carried_messages_do_not_each_keep_the_body():
    """Each of 60 levels kept a copy of what it carries: over 1 GB for a
    10 MB message."""
    raw = _nested_rfc822(60) + b"body text\r\n" * 100_000
    tracemalloc.start()
    try:
        parsed = parse_email(raw, extensions=True)
        peak = tracemalloc.get_traced_memory()[1]
    finally:
        tracemalloc.stop()
    assert parsed is not None
    assert peak < 15 * len(raw)


def _parameters(name: bytes, value: bytes, size: int) -> bytes:
    """A ``name`` field of about ``size`` bytes of parameters, folded."""
    line = b"; a=b" * 150
    return name + b": " + b"\r\n ".join([value, *[line] * (size // len(line))])


def _one_part(fields: bytes) -> bytes:
    return b"--b\r\n" + fields + b"\r\n\r\nx\r\n"


_MULTIPART = HEAD + b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"
_CARRIED = HEAD + b"Content-Type: message/rfc822\r\n\r\n"
_BIG_TYPE = _parameters(b"Content-Type", b"text/plain", 95_000)


@pytest.mark.parametrize(
    ("raw", "defect"),
    [
        pytest.param(
            _MULTIPART
            + _one_part(_parameters(b"Content-Type", b"text/plain", 3_000_000)),
            "MimeHeaderLimitDefect",
            id="one part, one field",
        ),
        pytest.param(
            _MULTIPART
            + _one_part(_parameters(b"Content-Disposition", b"inline", 3_000_000)),
            "MimeHeaderLimitDefect",
            id="one part, one Content-Disposition",
        ),
        pytest.param(
            _MULTIPART + _one_part(b"\r\n".join([_BIG_TYPE] * 30)),
            "MimeHeaderLimitDefect",
            id="one part, many fields",
        ),
        pytest.param(
            _MULTIPART
            + _one_part(_parameters(b"Content-Type", b"text/plain", 3_000)) * 990,
            "MimeHeaderLimitDefect",
            id="many parts",
        ),
        pytest.param(
            _CARRIED + _parameters(b"Content-Type", b"text/plain", 3_000_000),
            "MimePartLimitDefect",
            id="carried message",
        ),
        pytest.param(
            _CARRIED
            + (_BIG_TYPE.replace(b"text/plain", b"message/rfc822") + b"\r\n\r\n") * 60,
            "MimePartLimitDefect",
            id="nested carried messages",
        ),
        pytest.param(
            HEAD + b"\r\n".join([_BIG_TYPE] * 30) + b"\r\n\r\nx\r\n",
            None,
            id="the message's own fields",
        ),
    ],
)
def test_oversized_mime_fields_are_not_parsed(raw, defect):
    """Each byte of parameters costs far more than one of text: 9 MB of
    them took over 10 s and up to 1.5 GB."""
    start = time.process_time()
    parsed = parse_email(raw, extensions=True)
    assert time.process_time() - start < 5.0
    if defect is None:
        assert parsed is None
    else:
        assert parsed is not None
        assert defect in parsed["_ext"]["defects"]


def _list(name: bytes, count: int) -> bytes:
    """Fields of 45,000 addresses or words, ``count`` in all."""
    value = b"\r\n ".join([b"a," * 450] * 100)
    return (name + b": " + value + b"\r\n") * (count // 45_000)


_ATTACHED = (
    b"--b\r\nContent-Type: application/octet-stream; name=x.exe\r\n"
    b"Content-Transfer-Encoding: base64\r\n\r\nTVo=\r\n--b--\r\n"
)
_CARRIED_PART = b"--b\r\nContent-Type: message/rfc822\r\n"


def _in_parts(content: bytes) -> bytes:
    return _MULTIPART + content + b"\r\n" + _ATTACHED


@pytest.mark.parametrize(
    ("raw", "defect"),
    [
        pytest.param(HEAD + _list(b"Cc", 270_000), None, id="addresses"),
        pytest.param(HEAD + _list(b"Keywords", 270_000), None, id="keywords"),
        pytest.param(
            HEAD + (b"X-A: " + b"x" * 90_000 + b"\r\n") * 12, None, id="1 MiB"
        ),
        pytest.param(
            _in_parts(b"--b\r\n" + _list(b"To", 270_000) + b"\r\nx"),
            "MimeHeaderLimitDefect",
            id="addresses of a part",
        ),
        pytest.param(
            _in_parts((b"--b\r\n" + b"Date: y\r\n" * 990 + b"\r\nx\r\n") * 67),
            "MimeHeaderLimitDefect",
            id="fields",
        ),
        pytest.param(
            _in_parts(b"--b\r\n X: y\r\n" + _list(b"To", 270_000) + b"\r\nx"),
            "MimeHeaderLimitDefect",
            id="part not read",
        ),
        pytest.param(
            _in_parts(_CARRIED_PART + b"\r\n" + _list(b"To", 270_000) + b"\r\nx"),
            "MimePartLimitDefect",
            id="carried message",
        ),
        pytest.param(
            _in_parts(
                _CARRIED_PART
                + b"Content-Transfer-Encoding: base64\r\n\r\n"
                + base64.encodebytes(_list(b"To", 270_000) + b"\r\nx")
            ),
            "MimePartLimitDefect",
            id="carried message in base64",
        ),
        pytest.param(
            _in_parts(
                _CARRIED_PART + b"\r\n X: y\r\n" + _list(b"To", 270_000) + b"\r\nx"
            ),
            "MimePartLimitDefect",
            id="carried message read otherwise",
        ),
        pytest.param(
            _in_parts(
                b"--b\r\nContent-Type: multipart/mixed\r\n\r\n--c\r\n"
                + _list(b"To", 270_000)
                + b"\r\nx"
            ),
            "MimePartLimitDefect",
            id="multipart not split",
        ),
    ],
)
def test_header_fields_past_the_third_party_limits(raw, defect):
    """mail-parser skips the fields of the next parts: it does not decode
    them."""
    if defect is None:
        raw += _MULTIPART[len(HEAD) :] + _ATTACHED
        assert parse_email(raw) is None
        return
    parsed = parse_email(raw, extensions=True)
    assert parsed is not None
    assert defect in parsed["_ext"]["defects"]


@pytest.mark.parametrize(
    "raw",
    [
        pytest.param(
            HEAD + _list(b"Cc", 225_000) + _MULTIPART[len(HEAD) :] + _ATTACHED,
            id="addresses",
        ),
        pytest.param(
            _in_parts((b"--b\r\n" + b"Date: y\r\n" * 990 + b"\r\nx\r\n") * 66),
            id="fields",
        ),
        pytest.param(
            _in_parts(_CARRIED_PART + b"\r\n" + _list(b"To", 225_000) + b"\r\nx"),
            id="carried message",
        ),
        pytest.param(
            HEAD + (b"X-A: " + b"x" * 90_000 + b"\r\n") * 12 + b"\r\nx\r\n",
            id="1 MiB without MIME fields",
        ),
    ],
)
def test_header_fields_within_the_third_party_limits(raw):
    """mail-parser keeps them all."""
    parsed = parse_email(raw, extensions=True)
    assert parsed is not None
    assert not {"MimeHeaderLimitDefect", "MimePartLimitDefect"} & set(
        parsed["_ext"]["defects"]
    )


def test_a_repeated_name_parameter_is_read_in_linear_time():
    """Each value was inserted before the others: 11 s for 1 MB of them."""
    value = b"text/plain" + b"\r\n ".join([b";name=a" * 130] * 1050)
    raw = _MULTIPART + _one_part(b"Content-Type: " + value)
    start = time.process_time()
    parsed = parse_email(raw, extensions=True)
    assert time.process_time() - start < 5.0
    assert parsed is not None
    assert "MimeHeaderLimitDefect" not in parsed["_ext"]["defects"]


@pytest.mark.parametrize("last", [b"<a@b.cd>", b"<a@b.cd> "])
def test_reply_to_fields_are_compared_at_once(last):
    """Each field was parsed twice, with a budget of its own: 15 s for
    10 MB of them."""
    value = b",\r\n ".join([b"<a@b.cd>"] * 8_000)
    fields = [value] * 30 + [value[: -len(b"<a@b.cd>")] + last]
    raw = HEAD + b"".join(b"Reply-To: " + f + b"\r\n" for f in fields) + b"\r\nx\r\n"
    start = time.process_time()
    parsed = parse_email(raw, extensions=True)
    assert time.process_time() - start < 2.0
    assert parsed is not None


def test_reply_to_fields_too_long_to_compare_are_not_shown():
    value = b",\r\n ".join([b"<a@b.cd>"] * 8_000)
    fields = b"Reply-To: " + value + b"\r\nReply-To: " + value + b" \r\n"
    raw = HEAD + fields + b"\r\nx\r\n"
    parsed = parse_email(raw, extensions=True)
    assert parsed is not None
    assert parsed["replyTo"] == []
    assert "ConflictingReplyToDefect" in parsed["_ext"]["defects"]


def test_a_carried_message_to_many_recipients_is_within_the_mime_limits():
    """Only the ``Content-*`` fields count."""
    size = 2 * DEFAULT_PARSE_OPTIONS.max_mime_header_bytes
    recipients = b",\r\n ".join([b"user@example.com"] * (size // 16))
    raw = _CARRIED + b"To: " + recipients + b"\r\n\r\nx\r\n"
    parsed = parse_email(raw, extensions=True)
    assert parsed is not None
    assert not {"MimeHeaderLimitDefect", "MimePartLimitDefect"} & set(
        parsed["_ext"]["defects"]
    )


def test_a_subject_of_spaces_is_read_in_linear_time():
    """A run of spaces with no line break was rescanned from each space:
    about 30 s for one just under ``max_header_value_bytes``."""
    raw = b"From: a@example.com\r\nSubject: a" + b" " * 100_000 + b"b\r\n\r\nx\r\n"
    start = time.perf_counter()
    parsed = parse_email(raw)
    assert time.perf_counter() - start < 1.0
    assert parsed is not None
    assert parsed["subject"] == "a" + " " * 100_000 + "b"


def test_a_from_of_quotes_ending_in_a_backslash_is_read_in_linear_time():
    """An unclosed quoted-string ending in a backslash was rescanned from
    each quote: about 50 s for a 100 KB From."""
    value = b'\\" ' * 33_000
    folded = b"\r\n ".join(value[i : i + 900] for i in range(0, len(value), 900))
    raw = b'From: "' + folded + b"\\\r\nSubject: s\r\n\r\nx\r\n"
    start = time.perf_counter()
    parsed = parse_email(raw, extensions=True)
    assert time.perf_counter() - start < 2.0
    assert parsed is not None
    assert "MultipleFromAddressesDefect" not in parsed["_ext"]["defects"]


def test_a_from_of_angle_brackets_is_read_in_linear_time():
    """Each unclosed ``<`` was a scan to the end of the value: about 4 s
    for a 100 KB From."""
    raw = b"From: " + b"<" * 99_000 + b"\r\nSubject: s\r\n\r\nx\r\n"
    start = time.perf_counter()
    parsed = parse_email(raw, extensions=True)
    assert time.perf_counter() - start < 1.0
    assert parsed is not None


@pytest.mark.parametrize(
    ("value", "subject"),
    [
        ("a  b", "a  b"),
        ("a \t b", "a b"),
        ("a\r\n b", "a b"),
        ("a     b", "a b"),
        ("a \u0085\x0b\x0c c", "a c"),
    ],
)
def test_a_run_of_white_space_with_a_break_is_one_space(value, subject):
    parsed = parse_email(
        f"From: a@example.com\r\nSubject: {value}\r\n\r\nx\r\n".encode()
    )
    assert parsed is not None
    assert parsed["subject"] == subject


def test_the_deadline_interrupts_a_parse_that_does_not_end(monkeypatch):
    """The guard above, checked against a loop in place of the parser."""
    monkeypatch.setitem(PAYLOADS, "endless", b"x")
    monkeypatch.setattr(sys.modules[__name__], "TIME_LIMIT", 0.2)

    def never(_raw):
        while True:
            time.sleep(0.01)

    monkeypatch.setattr(sys.modules[__name__], "parse_email", never)
    with pytest.raises(TimeoutError, match="still parsing"):
        test_parsing_ends_with_a_message_or_none("endless")


def test_a_line_break_decoded_from_a_header_cannot_be_written_back_as_one():
    """CVE-2024-6923 in the stdlib: an encoded-word that decodes to a line
    break, written back unquoted, became a header of the sender's choosing.

    Both sides stop it: the parser puts the subject on one line, and the
    composer strips a line break from a subject that never went through
    the parser.
    """
    parsed = parse_email(PAYLOADS["encoded-word holding a newline"])
    assert parsed is not None
    assert parsed["subject"] == "foo Bcc: x@y"

    reply = compose_email(
        {
            "subject": "Re: foo\nBcc: x@y",
            "sentAt": "2026-11-11T10:00:00Z",
            "from": [{"email": "a@example.com"}],
            "to": [{"email": "b@example.com"}],
            "textBody": [{"content": "hi"}],
        }
    )
    headers = reply.split(b"\r\n\r\n", 1)[0].split(b"\r\n")
    assert not any(line.lower().startswith(b"bcc:") for line in headers), headers
    assert b"Subject: Re: fooBcc: x@y" in headers
