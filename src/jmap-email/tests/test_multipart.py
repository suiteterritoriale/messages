"""The rspamd readings of ``jmap_email.multipart``, function by function.

Expected values follow rspamd 4.3.3 (``content_type.c``, ``mime_parser.c``,
``str_util.c``); the base64 ones are what ``rspamd_util.decode_base64``
returns.
"""

import tracemalloc

import pytest

from jmap_email.multipart import (
    Delimiters,
    MediaType,
    Param,
    boundary,
    decode_base64,
    decode_quoted_printable,
    decode_uuencode,
    delimiter_key,
    find_end_of_headers,
    looks_base64,
    media_type,
    part_sections,
    read_part_headers,
    sanity_checked,
    split,
    transfer_encoding,
)


def _params(value):
    media = media_type(value)
    assert media is not None
    return [(p.name, p.value, p.quoted) for p in media.params]


class TestMediaType:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("text/plain", ("text", "plain")),
            ("TEXT/Plain", ("text", "plain")),
            ("multipart", ("multipart", "")),
            ("multipart /mixed", ("multipart", "mixed")),
            ("multipart(c)/mixed", ("multipart", "mixed")),
            ("text (c)/html", ("text", "html")),
            ("text(a)(b)/html", ("text", "html")),
            ("text(a \\) b)/html", ("text", "html")),
            ("text/html(c)", ("text", "html")),
            ("multipart x/mixed", ("multipart", "")),
            ("multipart; boundary=a", ("multipart", "")),
            ("text/ (c)plain", ("text", "plain")),
            ("multipart/alternate", ("multipart", "alternative")),
            # VT is no space to GLib.
            ("text/plain\x0bx", ("text", "plain\x0bx")),
        ],
    )
    def test_type_and_subtype(self, value, expected):
        media = media_type(value)
        assert media is not None
        assert (media.type, media.subtype) == expected

    @pytest.mark.parametrize("value", ["", " ", ";", "(c)", "/plain"])
    def test_no_type(self, value):
        assert media_type(value) is None

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("text/plain; A=b", [("a", "b", False)]),
            ("text/plain;a=b;", [("a", "b", False)]),
            ("text/plain; a = b", [("a", "b", False)]),
            ("text/plain; a =b", [("a", "b", False)]),
            # A second "=" starts the value.
            ("text/plain; a==b", [("a", "=b", False)]),
            ("text/plain; a b=c", [("b", "c", False)]),
            ("text/plain; =b", []),
            ("text/plain; a=b c=d", [("a", "b", False), ("c", "d", False)]),
            ("text/plain; a=b(c) d=e", [("a", "b", False), ("d", "e", False)]),
            ("text/plain; a=b(c)d=e", [("a", "b", False), ("d", "e", False)]),
            ("text/plain; (a(b)c=d) x=y", [("x", "y", False)]),
            # An escaped ")" does not end a comment.
            ("text/plain; (a \\) b=c) d=e", [("d", "e", False)]),
            ("text/plain; a(c)=b", [("a", "b", False)]),
            ("text/plain; a (c) = (c) b", [("a", "b", False)]),
            # Each parameter starts afresh, after white space too.
            ("text/plain; a=b c d=e", [("a", "b", False), ("d", "e", False)]),
            ("text/plain; a==b c d=e", [("a", "=b", False), ("d", "e", False)]),
            ("text/plain; x=a ; b=c", [("x", "a", False), ("b", "c", False)]),
            # A name without a value ends at ";".
            ("text/plain; a;b=c", [("b", "c", False)]),
            ("text/plain; a ;b=c", [("b", "c", False)]),
            ("text/plain; a=;b=c", [("a", "", False), ("b", "c", False)]),
            ("text/plain; a=b (unclosed", [("a", "b", False)]),
        ],
    )
    def test_params(self, value, expected):
        assert _params(value) == expected

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ('a="b"', [("a", "b", True)]),
            ('a="b";c=d', [("a", "b", True), ("c", "d", False)]),
            ('a="b" c=d', [("a", "b", True), ("c", "d", False)]),
            ('a="b"(x)c=d', [("a", "b", True), ("c", "d", False)]),
            ('a="b"c=d', [("a", "b", True), ("c", "d", False)]),
            ('a="b" ; c=d', [("a", "b", True), ("c", "d", False)]),
            # The "=" of a="b" is not taken for one of c.
            ('a="b"c d', [("a", "b", True)]),
            ('a="b\\"c"', [("a", 'b"c', True)]),
            ('a="zz""', [("a", "zz", True)]),
            ('a="b\\', []),
            ('a="b', []),
        ],
    )
    def test_quoted_values(self, value, expected):
        assert _params("multipart/mixed; " + value) == expected


def _media(*params):
    return MediaType("multipart", "mixed", [Param(n, v, q) for n, v, q in params])


class TestBoundary:
    @pytest.mark.parametrize(
        ("params", "expected"),
        [
            ([], ""),
            ([("x", "a", False)], ""),
            ([("boundary", "a", False), ("boundary", "b", False)], "a"),
            ([("boundary", "a", False), ("boundary*", "''b", False)], "a"),
            ([("boundary*", "utf-8''a%41", False)], "aA"),
            ([("boundary*", "a", False)], "a"),
            ([("boundary*", "x'a", False)], "a"),
            ([("boundary*", "''%E9", False)], "\udce9"),
            # No data, or a bad escape: the next one is taken.
            ([("boundary*", "utf-8''", False), ("boundary*", "''b", False)], "b"),
            ([("boundary*", "''a%4", False), ("boundary*", "''b", False)], "b"),
            ([("boundary*0", "a", False), ("boundary*", "''b", False)], "b"),
            ([("boundary*0", "a", False), ("boundary*1", "b", False)], "ab"),
            ([("boundary*1", "b", False), ("boundary*0", "a", False)], "ab"),
            (
                [("boundary*0*", "utf-8''%41", False), ("boundary*1*", "%42", False)],
                "AB",
            ),
            ([("boundary*0", "a%41", False)], "a%41"),
            ([("boundary*0", "a", False), ("boundary*2", "c", False)], "a"),
            # A repeated piece, or a quoted starred one, ends the pieces.
            (
                [
                    ("boundary*0", "a", False),
                    ("boundary*0", "b", False),
                    ("boundary*1", "c", False),
                ],
                "a",
            ),
            ([("boundary*0", "a", False), ("boundary*1*", "b", True)], "a"),
            ([("boundary*0", "a", False), ("boundary*1", "b", True)], "ab"),
            # Not pieces: a leading zero, or past 999.
            ([("boundary*01", "a", False)], ""),
            ([("boundary*1000", "a", False)], ""),
            ([("boundary*1", "a", False), ("boundary", "b", False)], "b"),
            ([("boundary*1", "a", False)], ""),
        ],
    )
    def test_boundary(self, params, expected):
        assert boundary(_media(*params)) == expected

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("AbC", b"abc"),
            ("a \t", b"a"),
            (" ", b" "),
            ("\t ", b"\t"),
            ("é", b"\xc3\xa9"),
        ],
    )
    def test_delimiter_key(self, value, expected):
        assert delimiter_key(value) == expected

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("a\tb", "a b"),
            ("a\r\n\fb", "a   b"),
            ("a\x01\x0b\x1f\x7fb", "a????b"),
            ("a\x00b", "a?b"),
            ("a\udcffb", "a\ufffdb"),
            ("é~", "é~"),
        ],
    )
    def test_sanity_checked(self, value, expected):
        assert sanity_checked(value) == expected


class TestDelimiters:
    def test_lines(self):
        body = b"--A \t\r\nx\n--b\ny\r--c-- \r\nz\r\n--\r\n---\r\n--d"
        lines = Delimiters(body).lines
        assert [(line.key, line.closing, line.full) for line in lines] == [
            (b"a", False, b"a"),
            (b"b", False, b"b"),
            (b"c", True, b"c--"),
            (b"-", False, b"-"),
            (b"d", False, b"d"),
        ]
        # The data after a closing line starts at its final dashes.
        assert [body[line.start : line.start + 1] for line in lines] == [
            b"x",
            b"y",
            b"-",
            b"-",
            b"",
        ]

    def test_line_breaks(self):
        assert [line.start for line in Delimiters(b"--a\rX").lines] == [4]
        assert [line.start for line in Delimiters(b"--a\nX").lines] == [4]
        assert [line.start for line in Delimiters(b"--a \r\nX").lines] == [6]
        assert [line.start for line in Delimiters(b"--a  ").lines] == [5]

    def test_a_closing_line_is_found_by_both_keys(self):
        delimiters = Delimiters(b"--a--")
        assert delimiters.by_key == {b"a": [0], b"a--": [0]}

    def test_limit(self):
        delimiters = Delimiters(b"--a\n--b\n--c", limit=2)
        assert [line.key for line in delimiters.lines] == [b"a", b"b"]

    @pytest.mark.parametrize("line", [b"\n--x", b"\n--\n"])
    def test_lines_past_the_limit_take_no_memory(self, line):
        """A list of every ``--`` line start took over 100 MB for 10 MiB."""
        body = line * (10 * 1024 * 1024 // len(line))
        tracemalloc.start()
        try:
            Delimiters(body)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 50_000_000


def _split(body, key, start=0, end=None):
    end = len(body) if end is None else end
    found = split(Delimiters(body), start, end, key)
    return (
        [body[a:b] for a, b in found.parts],
        body[slice(*found.preamble)],
        body[slice(*found.epilogue)],
        found.found,
        found.closed,
        found.key,
    )


class TestSplit:
    def test_parts(self):
        body = b"pre\r\n--A\r\nx\r\n--a\r\ny\r\n--a--\r\nepi"
        assert _split(body, b"a") == (
            [b"x", b"y"],
            b"pre\r\n",
            b"epi",
            True,
            True,
            b"a",
        )

    def test_the_first_delimiter_line_is_taken_without_a_boundary(self):
        body = b"--zz\r\nx\r\n--zz--"
        assert _split(body, None) == ([b"x"], b"", b"", True, True, b"zz")

    def test_no_delimiter_line(self):
        assert _split(b"text", None) == ([], b"text", b"", False, False, None)
        assert _split(b"--a\r\nx", b"b") == ([], b"--a\r\nx", b"", False, False, b"b")

    def test_lines_past_the_end_are_not_read(self):
        body = b"x\r\n--a\r\ny"
        assert _split(body, None, end=2) == ([], b"x\r", b"", False, False, None)
        assert _split(body, b"a", end=2)[3] is False
        body = b"--a\r\nx\r\n--a\r\ny"
        # A line whose dashes are at the end is still read.
        assert _split(body, b"a", end=8)[0] == [b"x"]
        assert _split(body, b"a", end=7)[0] == [b"x\r"]

    def test_lines_whose_data_starts_before_the_start_are_not_read(self):
        body = b"--a\r\nx\r\n--a\r\ny\r\n--a--"
        assert _split(body, b"a", start=5)[0] == [b"x", b"y"]
        assert _split(body, b"a", start=6)[0] == [b"y"]

    def test_unclosed(self):
        assert _split(b"--a\r\nx\r\n", b"a") == (
            [b"x\r\n"],
            b"",
            b"",
            True,
            False,
            b"a",
        )

    def test_empty_parts_are_left_out(self):
        assert _split(b"--a\r\n\r\n--a\r\nx\r\n--a--", b"a")[0] == [b"x"]
        assert _split(b"--a\r\n--a--", b"a")[0] == []

    def test_a_delimiter_right_after_another_is_part_of_the_next_part(self):
        body = b"--a\r\n--a\r\n\r\n--a\r\nx\r\n--a--"
        assert _split(body, b"a")[0] == [b"--a\r\n", b"x"]

    def test_the_line_break_before_a_delimiter_is_its_own(self):
        assert _split(b"--a\r\nx\r--a--", b"a")[0] == [b"x"]
        assert _split(b"--a\r\nx\n\r\n--a--", b"a")[0] == [b"x\n"]

    def test_a_closing_line_followed_by_one_of_its_boundary_does_not_close(self):
        body = b"--a\r\nx\r\n--a--\r\ny\r\n--a\r\nz\r\n--a--\r\ne"
        assert _split(body, b"a") == (
            [b"x", b"--\r\ny", b"z"],
            b"",
            b"e",
            True,
            True,
            b"a",
        )

    def test_a_closing_line_followed_by_another_boundary_closes(self):
        body = b"--a\r\nx\r\n--a--\r\n--b\r\n"
        assert _split(body, b"a") == ([b"x"], b"", b"--b\r\n", True, True, b"a")

    def test_a_closing_line_of_another_boundary_does_not_close(self):
        body = b"--a--\r\ny\r\n--a--\r\nz"
        assert _split(body, b"a--") == (
            [b"--\r\ny", b"--\r\nz"],
            b"",
            b"",
            True,
            False,
            b"a--",
        )

    def test_a_closing_line_of_the_boundary_closes(self):
        body = b"--a----\r\ny"
        assert _split(body, b"a--") == ([], b"", b"y", True, True, b"a--")


class TestFindEndOfHeaders:
    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"A: b\r\n\r\nbody", (6, 8)),
            (b"A: b\r\n\r\n", (6, 8)),
            (b"A: b\n\nbody", (5, 6)),
            (b"A: b\r\rbody", (5, 6)),
            (b"A: b\r\r", (5, 6)),
            # CR CR LF: the LF is the second line break.
            (b"A: b\r\r\nbody", (6, 7)),
            (b"A: b\rX: y\r\rbody", (10, 11)),
            (b"A: b\n\r\r\nbody", (5, 8)),
            (b"A: b\n\rX\n\n", (8, 9)),
            (b"A: b\n\r X\n\n", (9, 10)),
            # Lines of white space.
            (b"A: b\r\n \r\n\r\nbody", (9, 11)),
            (b"A: b\r \r\n\r\n", (8, 10)),
            # CR CR ends no section after a line break and white space.
            (b"A: b\r \r\rX\n\n", (10, 11)),
            (b"A: b\n \r\rX\n\n", (10, 11)),
            (b"A: b\n \rX\n\n", (9, 10)),
            (b"A: b\n \r X\n\n", (10, 11)),
            (b"A: b\n \r\nX\n\n", (10, 11)),
            (b"A: b\n \r\n", (6, 7)),
            (b"A: b\n \n", (6, 7)),
            (b"A: b\n \n \n\nbody", (9, 10)),
            (b"A: b\n  x\n\n", (9, 10)),
            (b"A: b\n\x0cx\n\n", (8, 9)),
            (b"A: b\r\nC: d", None),
            (b"A: b\r\n\r", None),
        ],
    )
    def test_end(self, data, expected):
        assert find_end_of_headers(data, 0, len(data)) == expected

    def test_range(self):
        assert find_end_of_headers(b"\n\nA: b\n\nbody", 2, 8) == (7, 8)
        assert find_end_of_headers(b"A: b\n\nbody", 0, 5) is None


class TestPartHeaders:
    @pytest.mark.parametrize(
        ("section", "expected", "skipped"),
        [
            (b"A: 1\r\n folded\r\nB :2", b"A: 1\r\n folded\r\nB:2\r\n\r\n", 0),
            (b"A: 1\rB: 2\n\tc", b"A: 1\r\nB: 2\r\n\tc\r\n\r\n", 0),
            (b"A: 1\r\n \t\r\nB: 2", b"A: 1\r\nB: 2\r\n\r\n", 0),
            (b" x\r\nA: 1", b"A: 1\r\n\r\n", 1),
            (b"garbage\r\nA: 1\r\n", b"A: 1\r\n\r\n", 1),
            (b"1A: 1\r\nA: 1", b"A: 1\r\n\r\n", 1),
            # A name the stdlib would not read, and the line folded after it.
            (b"A\x80b: 1\r\n more\r\nA: 1", b"A: 1\r\n\r\n", 2),
        ],
    )
    def test_read_part_headers(self, section, expected, skipped):
        assert read_part_headers(section) == (
            expected,
            ["SkippedHeaderLineDefect"] * skipped,
        )

    @pytest.mark.parametrize(
        ("body", "expected"),
        [
            (b"\r\nx", (None, 2)),
            (b"\nx", (None, 1)),
            (b"\rx", (None, 1)),
            (b"A: 1\r\nx", (None, 0)),
            (b"A: 1\r\n\r\nx", (b"A: 1\r\n", 8)),
        ],
    )
    def test_part_sections(self, body, expected):
        assert part_sections(body, 0, len(body)) == expected


class TestTransferEncoding:
    @pytest.mark.parametrize(
        ("values", "expected"),
        [
            ([], None),
            (["Base64"], "base64"),
            ([" base64;"], "base64"),
            (["--Base-64.."], "base64"),
            (["base64 (c)"], "base64"),
            (["(a)(b(c)) base64"], "base64"),
            (["(a \\) b) base64"], "base64"),
            (["ba(c)se64"], None),
            (["base64 x"], None),
            (["x", "binary"], "8bit"),
            (["7BIT"], "7bit"),
            (["quoted-printable"], "quoted-printable"),
            (["x-uue"], "uuencode"),
            (["X-UUencode"], "uuencode"),
            (["uue"], None),
            # Comments take no room; the copy ends past 127 characters.
            (["(" + "c" * 200 + ") base64"], "base64"),
            (["-" * 120 + " base64"], "base64"),
            (["-" * 121 + " base64"], None),
        ],
    )
    def test_transfer_encoding(self, values, expected):
        assert transfer_encoding(values) == expected

    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"aGk=\r\nbG8=\r\n", True),
            (b"  aGk=\t\n\n", True),
            (b"aGk =", False),
            (b"a-b", False),
            (b"", False),
            (b"\r\n \r\n", False),
        ],
    )
    def test_looks_base64(self, data, expected):
        assert looks_base64(data) is expected


class TestDecodeBase64:
    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"aGk=", b"hi"),
            (b"aGk=\n", b"hi"),
            (b"QUJD", b"ABC"),
            (b"Q", b""),
            (b"QQ=", b"A"),
            (b"QQ==", b"A"),
            (b"QQ=\n", b"A"),
            (b"QQ==\n", b"A"),
            (b"QQ=x", b"A"),
            (b"QQ==QQ==", b"AA"),
            (b"aGk=aGk=", b"hi\x1a\x1a"),
            (b"QQ=\x80\x80x", b"A"),
            (b"Q!Q", b"A"),
            # A "=" after a character that is not base64 is skipped too.
            (b"QQ!=x", b"A\x0c"),
            (b"QQQ!=Q", b"A\x04\x10"),
            (b"Q\xff\xfeQ", b"A"),
            (b"=QQ", b"A"),
        ],
    )
    def test_as_rspamd_decodes(self, data, expected):
        assert decode_base64(data) == expected

    def test_long_data(self):
        """Whole groups between the "=" that count go to the stdlib."""
        data = b"QUJD" * 50 + b"\r\n" + b"QQ=xQUJD" * 3 + b"QUJ"
        assert decode_base64(data) == b"ABC" * 50 + b"AABC" * 3 + b"AB"


class TestDecodeQuotedPrintable:
    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"caf=C3=a9", b"caf\xc3\xa9"),
            (b"a=\r\nb=\nc=\rd", b"abcd"),
            # The stdlib drops what follows "=" CR up to the next LF.
            (b"via=\rJUNK\ngra", b"viaJUNK\ngra"),
            (b"a=\r", b"a"),
            # The stdlib reads "==" as "=".
            (b"a==41", b"a==41"),
            (b"a===41", b"a==A"),
            (b"=4=41", b"=4=41"),
            (b"=4=", b"=4="),
            (b"=4x=41", b"=4xA"),
            (b"=x", b"=x"),
            (b"= \r\n", b"= \r\n"),
            (b"x=", b"x="),
            (b"x=4", b"x"),
            (b"trailing \t\r\n", b"trailing \t\r\n"),
            (b"a_b", b"a_b"),
        ],
    )
    def test_as_rspamd_decodes(self, data, expected):
        assert decode_quoted_printable(data) == expected


def _uu(*lines):
    return b"begin 644 a.txt\n" + b"\n".join(lines)


class TestDecodeUuencode:
    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (_uu(b"#86)C", b"`", b"end"), b"abc"),
            (b"\r\n\n" + _uu(b"#86)C\r\n\r\n#86)C"), b"abcabc"),
            # Bytes as the line allows: whole groups, then one short of the
            # characters left.
            (_uu(b"&86)C"), b"abc"),
            (_uu(b"&86)C86"), b"abca"),
            (_uu(b"&86)C86)"), b"abcab"),
            (_uu(b"!86)C"), b"a"),
            (_uu(b'"8'), b""),
            # Characters past the count are not read.
            (_uu(b"!86\x7f"), b"a"),
            (_uu(b"!"), b""),
            (_uu(b" 86)C", b"#86)C"), b""),
            (_uu(), b""),
            (b"begin 644 a.txt", b""),
            (b"begin 64\n#86)C", b"abc"),
        ],
    )
    def test_decoded(self, data, expected):
        assert decode_uuencode(data) == expected

    @pytest.mark.parametrize(
        "data",
        [
            b"#86)C\n",
            b"Begin 644 a.txt\n#86)C\n",
            b"begin 644 a\n",
            # Shorter than 14 bytes.
            b"begin 6\n#86)C",
            _uu(b"#86)\x7f"),
            _uu(b"#86a)"),
            _uu(b"!8\x10"),
        ],
    )
    def test_kept_as_it_is(self, data):
        assert decode_uuencode(data) is None

    @pytest.mark.parametrize(
        ("data", "expected"),
        [
            (b"aGVsbG8=", b"hello"),
            (b"aGVsbG8gd29ybGQ", b"hello world"),
            (b"aGVsbG8gd29ybGQ!x", b"hello world1"),
            (b"aGVsbG8gd29ybA=", b"hello worl"),
            (b"aGVsbG8gd29ybA==", b"hello worl"),
            (b"", b""),
            # Not when the data ends in what the decoder skips.
            (b"aGVsbG8=\n====\n", None),
            (b"aGVsbG8gd29ybGQ\n", None),
            (b"aGVsbG8gd29ybGQ==", None),
            (b"aGVsbG8gd29ybA=x", None),
            (b"aGVsbG8gd29ybA==\r\n", None),
            (b"aGVsbG8gd29ybA=" + b"Q", None),
            # A final "=" is padding in fourth place only.
            (b"QUJDQ=", None),
            (b"QUJD=", None),
            (b"QUJDQUJ=", b"ABCAB"),
        ],
    )
    def test_base64(self, data, expected):
        assert decode_uuencode(b"begin-base64 644 a\n" + data) == expected
