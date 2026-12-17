"""MIME structure (``jmap_email.multipart``)."""

import base64
import binascii
import tracemalloc

import pytest

from jmap_email import multipart
from jmap_email.multipart import MediaType, Param


class TestMediaType:
    @pytest.mark.parametrize(
        ("value", "media"),
        [
            ("text/plain", MediaType("text", "plain", [])),
            ("TEXT/Plain", MediaType("text", "plain", [])),
            # An unknown subtype is kept (rspamd reads "alternative").
            ("multipart/alternate", MediaType("multipart", "alternate", [])),
            ("text/plain; A=b", MediaType("text", "plain", [Param("a", "b", False)])),
            ("text/plain;a=b;", MediaType("text", "plain", [Param("a", "b", False)])),
            (
                'Text/HTML; Charset="UTF-8"',
                MediaType("text", "html", [Param("charset", "UTF-8", True)]),
            ),
            (
                "multipart/mixed;boundary=a;",
                MediaType("multipart", "mixed", [Param("boundary", "a", False)]),
            ),
            # A tab between items, as Outlook writes it.
            (
                'multipart/alternative;\tboundary="b c"',
                MediaType("multipart", "alternative", [Param("boundary", "b c", True)]),
            ),
            # White space around the "/", left by a fold, and around "=".
            ("application/ pdf", MediaType("application", "pdf", [])),
            ("application /pdf", MediaType("application", "pdf", [])),
            ("multipart /mixed", MediaType("multipart", "mixed", [])),
            (
                "text/plain; a = b ;c=d",
                MediaType(
                    "text", "plain", [Param("a", "b", False), Param("c", "d", False)]
                ),
            ),
            ("text/plain; a =b", MediaType("text", "plain", [Param("a", "b", False)])),
            (
                'a/b; name="x\\"y"',
                MediaType("a", "b", [Param("name", 'x"y', True)]),
            ),
            (
                'a/b; a="b";c=d',
                MediaType("a", "b", [Param("a", "b", True), Param("c", "d", False)]),
            ),
            (
                'a/b; a="b" ; c=d',
                MediaType("a", "b", [Param("a", "b", True), Param("c", "d", False)]),
            ),
            # UTF-8 in a quoted value (RFC 6532), held as surrogates.
            (
                'a/b; name="\udcc3\udca9"',
                MediaType("a", "b", [Param("name", "\xe9", True)]),
            ),
        ],
    )
    def test_read(self, value, media):
        assert multipart.media_type(value) == media

    @pytest.mark.parametrize(
        "value",
        [
            "",
            " ",
            ";",
            "/plain",
            "text",
            "text/",
            "multipart; boundary=a",
            "multipart x/mixed",
            # Comments, which readers take out or not.
            "(c)",
            "text/plain (comment)",
            "(c) text/plain",
            "multipart(c)/mixed",
            "text (c)/html",
            "text(a)(b)/html",
            "text(a \\) b)/html",
            "text/html(c)",
            "text/ (c)plain",
            "text/plain; a=b(c) d=e",
            "text/plain; a=b(c)d=e",
            "text/plain; (a(b)c=d) x=y",
            "text/plain; (a \\) b=c) d=e",
            "text/plain; a(c)=b",
            "text/plain; a (c) = (c) b",
            'text/plain; a="b"(x)c=d',
            "text/plain; a=b (unclosed",
            # A parameter without a value, or without ";" before it.
            "text/plain; charset",
            "text/plain; a;b=c",
            "text/plain; a ;b=c",
            "text/plain; a=;b=c",
            "text/plain; =b",
            "text/plain charset=utf-8",
            "text/plain; boundary=a boundary=b",
            "text/plain; a b=c",
            "text/plain; a=b c=d",
            "text/plain; a=b c d=e",
            "text/plain; a==b",
            "text/plain; a==b c d=e",
            'text/plain; name="a"b=c',
            'text/plain; a="b" c=d',
            'text/plain; a="b"c d',
            'text/plain; name="a""',
            'text/plain; name="a\\',
            'text/plain; name="a',
            'text/plain; name="a\tb"',
            'text/plain; name="a\x01b"',
            "text/plain; name=\udce9",
            'text/plain; name="\udce9"',
            "text/plain; name=caf\xe9",
            "text/pl\x00ain",
            "text/plain\x0bx",
        ],
    )
    def test_not_read(self, value):
        assert multipart.media_type(value) is None


def _media(params: str) -> MediaType:
    media = multipart.media_type("multipart/mixed" + params)
    assert media is not None
    return media


class TestBoundary:
    @pytest.mark.parametrize(
        ("params", "boundary"),
        [
            ("; boundary=a", "a"),
            ('; boundary="a b"', "a b"),
            ('; boundary="=_Part_1@host"', "=_Part_1@host"),
            ("; boundary=a; boundary=a", "a"),
            ('; boundary="' + "x" * 200 + '"', "x" * 200),
            # Kept as written; delimiter lines in another case are ambiguous.
            ('; boundary="AbC"', "AbC"),
        ],
    )
    def test_read(self, params, boundary):
        assert multipart.boundary(_media(params)) == boundary

    @pytest.mark.parametrize(
        ("params", "values"),
        [
            ("", []),
            ("; x=a", []),
            ('; boundary=""', [""]),
            ('; boundary=" "', [" "]),
            ('; boundary="a "', ["a "]),
            ('; boundary="a;b"', ["a;b"]),
            ('; boundary="a\\\\b"', ["a\\b"]),
            ('; boundary="a\\"b"', ['a"b']),
            ('; boundary="\udcc3\udca9"', ["\xe9"]),
            ('; boundary="\udcc3\udca9~"', ["\xe9~"]),
            ("; boundary=a; boundary=b", ["a", "b"]),
            # RFC 2231 forms (Rfc2231BoundaryDefect).
            ("; boundary=a; boundary*=utf-8''a", ["a", "utf-8''a"]),
            ("; boundary=a; boundary*=''b", ["a", "''b"]),
            ("; boundary*=utf-8''a%41", ["utf-8''a%41"]),
            ("; boundary*=a", ["a"]),
            ("; boundary*=x'a", ["x'a"]),
            ("; boundary*=''%E9", ["''%E9"]),
            ("; boundary*=utf-8''; boundary*=''b", ["utf-8''", "''b"]),
            ("; boundary*=''a%4; boundary*=''b", ["''a%4", "''b"]),
            ("; boundary*0=a; boundary*=''b", ["''b"]),
            ("; boundary*1=a; boundary=b", ["b"]),
            ("; boundary*0=a", []),
            ("; boundary*0=a; boundary*1=b", []),
            ("; boundary*1=b; boundary*0=a", []),
            ("; boundary*0*=utf-8''%41; boundary*1*=%42", []),
            ("; boundary*0=a%41", []),
            ("; boundary*0=a; boundary*2=c", []),
            ("; boundary*0=a; boundary*0=b; boundary*1=c", []),
            ('; boundary*0=a; boundary*1*="b"', []),
            ('; boundary*0=a; boundary*1="b"', []),
            ("; boundary*01=a", []),
            ("; boundary*1000=a", []),
            ("; boundary*1=a", []),
        ],
    )
    def test_not_read(self, params, values):
        media = _media(params)
        assert multipart.boundary(media) is None
        assert multipart.boundary_values(media) == values

    @pytest.mark.parametrize(
        "value", ["a \t", "\t ", "a\tb", "a\r\n\fb", "a\x01\x0b\x1f\x7fb", "a\x00b"]
    )
    def test_controls_make_the_content_type_not_read(self, value):
        assert multipart.media_type(f'multipart/mixed; boundary="{value}"') is None

    def test_values(self):
        media = _media("; boundary=a; boundary*=utf-8''b; boundary*0=c")
        assert multipart.boundary_values(media) == ["a", "utf-8''b"]


class TestCharsetParam:
    @pytest.mark.parametrize(
        ("params", "charset"),
        [
            ("", ""),
            ("; charset=UTF-8", "UTF-8"),
            ("; charset=a; charset=b", None),
            ("; charset*=utf-8''x", None),
            ("; charset=a; charset*0=b", None),
        ],
    )
    def test_charset(self, params, charset):
        media = multipart.media_type("text/plain" + params)
        assert media is not None
        assert multipart.charset_param(media) == charset


_TEN_MIB = 10 * 1024 * 1024


def _split(body: bytes, boundary: str = "b") -> multipart.Split:
    return multipart.split(multipart.Lines(body), 0, len(body), boundary)


def _parts(body: bytes, boundary: str = "b") -> list[bytes]:
    return [body[start:end] for start, end in _split(body, boundary).parts]


class TestLines:
    def test_lines(self):
        body = b"--A \t\r\nx\n--b\ny\r--c-- \r\nz\r\n--\r\n---\r\n--d"
        lines = multipart.Lines(body)
        assert lines.by_text == {
            b"a": [0],
            b"b": [9],
            b"c--": [15],
            b"-": [30],
            b"d": [35],
        }
        assert not lines.overflow

    def test_a_closing_line_is_a_candidate(self):
        assert multipart.Lines(b"--a--").candidates(b"a", 0, 5) == [0]

    def test_limit(self, monkeypatch):
        monkeypatch.setattr(multipart, "MAX_DELIMITERS", 2)
        lines = multipart.Lines(b"--a\n--b\n--c")
        assert (lines.by_text, lines.overflow) == ({b"a": [0], b"b": [4]}, True)


def _found(body: bytes, boundary: str, start: int = 0, end: int | None = None):
    end = len(body) if end is None else end
    found = multipart.split(multipart.Lines(body), start, end, boundary)
    return (
        [body[s:e] for s, e in found.parts],
        body[slice(*found.preamble)],
        body[slice(*found.epilogue)],
        found.found,
        found.closed,
        found.ambiguous,
    )


class TestSplitEdgeCases:
    """(parts, preamble, epilogue, found, closed, ambiguous)."""

    @pytest.mark.parametrize(
        ("body", "boundary", "expected"),
        [
            # Line breaks after a delimiter.
            (b"--a\rX", "a", ([], b"--a\rX", b"", False, False, True)),
            (b"--a\nX", "a", ([b"X"], b"", b"", True, False, False)),
            (b"--a \r\nX", "a", ([b"X"], b"", b"", True, False, False)),
            (b"--a  ", "a", ([], b"", b"", True, False, False)),
            (
                b"pre\r\n--A\r\nx\r\n--a\r\ny\r\n--a--\r\nepi",
                "a",
                ([b"y"], b"pre\r\n--A\r\nx\r\n", b"epi", True, True, True),
            ),
            (b"--zz\r\nx\r\n--zz--", "zz", ([b"x"], b"", b"", True, True, False)),
            (b"text", "b", ([], b"text", b"", False, False, False)),
            (b"--a\r\nx", "b", ([], b"--a\r\nx", b"", False, False, False)),
            (b"--a\r\nx\r\n", "a", ([b"x\r\n"], b"", b"", True, False, False)),
            # Empty parts are left out.
            (
                b"--a\r\n\r\n--a\r\nx\r\n--a--",
                "a",
                ([b"x"], b"", b"", True, True, False),
            ),
            (b"--a\r\n--a--", "a", ([], b"", b"", True, True, False)),
            (
                b"--a\r\n--a\r\n\r\n--a\r\nx\r\n--a--",
                "a",
                ([b"x"], b"", b"", True, True, False),
            ),
            # The line break before a delimiter is its own.
            (b"--a\r\nx\n\r\n--a--", "a", ([b"x\n"], b"", b"", True, True, False)),
            (b"--a\r\nx\r--a--", "a", ([b"x\r--a--"], b"", b"", True, False, True)),
            # Delimiters after the closing one.
            (
                b"--a\r\nx\r\n--a--\r\ny\r\n--a\r\nz\r\n--a--\r\ne",
                "a",
                ([b"x"], b"", b"y\r\n--a\r\nz\r\n--a--\r\ne", True, True, True),
            ),
            (
                b"--a\r\nx\r\n--a--\r\n--b\r\n",
                "a",
                ([b"x"], b"", b"--b\r\n", True, True, False),
            ),
            # A boundary ending in "--".
            (
                b"--a--\r\ny\r\n--a--\r\nz",
                "a--",
                ([b"y", b"z"], b"", b"", True, False, True),
            ),
            (b"--a----\r\ny", "a--", ([], b"", b"y", True, True, True)),
        ],
    )
    def test_split(self, body, boundary, expected):
        assert _found(body, boundary) == expected

    @pytest.mark.parametrize(
        ("body", "start", "end", "expected"),
        [
            (b"x\r\n--a\r\ny", 0, 2, ([], b"x\r", b"", False, False, False)),
            # A line whose dashes are at the end is not read.
            (b"--a\r\nx\r\n--a\r\ny", 0, 8, ([b"x\r\n"], b"", b"", True, False, False)),
            (b"--a\r\nx\r\n--a\r\ny", 0, 7, ([b"x\r"], b"", b"", True, False, False)),
            (
                b"--a\r\nx\r\n--a\r\ny\r\n--a--",
                5,
                None,
                ([b"y"], b"x\r\n", b"", True, True, False),
            ),
            (
                b"--a\r\nx\r\n--a\r\ny\r\n--a--",
                6,
                None,
                ([b"y"], b"\r\n", b"", True, True, False),
            ),
        ],
    )
    def test_range(self, body, start, end, expected):
        assert _found(body, "a", start, end) == expected


class TestSplit:
    def test_parts(self):
        body = b"pre\r\n--b\r\nX: 1\r\n\r\none\r\n--b\r\n\r\ntwo\r\n--b--\r\nepi\r\n"
        found = _split(body)
        assert [body[s:e] for s, e in found.parts] == [b"X: 1\r\n\r\none", b"\r\ntwo"]
        assert body[slice(*found.preamble)] == b"pre\r\n"
        assert body[slice(*found.epilogue)] == b"epi\r\n"
        assert (found.found, found.closed, found.ambiguous) == (True, True, False)

    def test_bare_line_feeds(self):
        assert _parts(b"--b\none\n--b\ntwo\n--b--\n") == [b"one", b"two"]

    def test_transport_padding(self):
        assert _parts(b"--b \t\r\none\r\n--b-- \r\n") == [b"one"]

    def test_not_closed(self):
        found = _split(b"--b\r\none\r\n")
        assert (found.found, found.closed) == (True, False)
        assert _parts(b"--b\r\none\r\n") == [b"one\r\n"]

    def test_not_found(self):
        found = _split(b"one\r\n--c\r\n")
        assert (found.found, found.parts, found.preamble) == (False, [], (0, 10))

    def test_empty_parts_are_left_out(self):
        assert _parts(b"--b\r\n--b\r\none\r\n--b--") == [b"one"]

    def test_closing_at_the_end_of_the_body(self):
        assert _split(b"--b\r\none\r\n--b--").closed

    @pytest.mark.parametrize(
        "body",
        [
            # Another case.
            b"--b\r\none\r\n--B\r\ntwo\r\n--b--\r\n",
            # After the closing delimiter.
            b"--b\r\none\r\n--b--\r\n--b\r\ntwo\r\n",
            # After a lone CR, a line break to some readers.
            b"--b\r\none\r--b\r\ntwo\r\n--b--\r\n",
            b"--b\rone\r\n--b--\r\n",
        ],
    )
    def test_ambiguous(self, body):
        assert _split(body).ambiguous

    def test_a_boundary_ending_in_dashes_is_ambiguous(self):
        assert _split(b"--b--\r\none\r\n--b----\r\n", "b--").ambiguous

    def test_text_after_the_boundary_is_no_delimiter(self):
        """rspamd takes the whole line, but trailing white space, as the
        boundary, so it does not split there either."""
        body = b"--b\r\none\r\n--b x\r\ntwo\r\n--b--\r\n"
        assert _parts(body) == [b"one\r\n--b x\r\ntwo"]
        assert not _split(body).ambiguous
        found = _split(b"--b\r\none\r\n--b--x\r\n")
        assert (found.closed, found.ambiguous) == (False, False)

    def test_past_max_delimiters(self, monkeypatch):
        monkeypatch.setattr(multipart, "MAX_DELIMITERS", 2)
        body = b"--x\r\n--y\r\n--b\r\none\r\n--b--\r\n"
        found = _split(body)
        assert (found.found, found.ambiguous) == (False, True)

    @pytest.mark.parametrize(
        "make",
        [
            lambda: b"\n--x" * (_TEN_MIB // 4),
            lambda: b"\n--\n" * (_TEN_MIB // 4),
            lambda: b"".join(b"\r--%07d" % n for n in range(_TEN_MIB // 10)),
        ],
        ids=["same", "empty", "distinct"],
    )
    def test_lines_take_bounded_memory(self, make):
        """A list of every ``--`` line of 10 MiB took over 100 MB."""
        body = make()
        tracemalloc.start()
        try:
            multipart.Lines(body)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 50_000_000

    def test_lines_are_shared(self):
        body = b"--a\r\n--b\r\none\r\n--b--\r\n--a--\r\n"
        lines = multipart.Lines(body)
        outer = multipart.split(lines, 0, len(body), "a")
        start, end = outer.parts[0]
        inner = multipart.split(lines, start, end, "b")
        assert [body[s:e] for s, e in inner.parts] == [b"one"]


class TestPartSection:
    @staticmethod
    def _section(part: bytes) -> multipart.PartSection:
        return multipart.part_section(part, 0, len(part))

    def test_fields(self):
        part = b"Content-Type: text/plain;\r\n charset=utf-8\r\nX-A:b\r\n\r\nbody"
        section = self._section(part)
        assert section.fields == [
            ("Content-Type", "text/plain;\r\n charset=utf-8"),
            ("X-A", "b"),
        ]
        assert (part[section.body_start :], section.alike) == (b"body", True)

    def test_bare_line_feeds(self):
        section = self._section(b"X-A: b\n\nbody")
        assert (section.fields, section.body_start, section.alike) == (
            [("X-A", "b")],
            8,
            True,
        )

    @pytest.mark.parametrize(
        ("part", "body"),
        [(b"\r\nbody", b"body"), (b"\nbody", b"body"), (b"just text", b"just text")],
    )
    def test_no_header_section(self, part, body):
        section = self._section(part)
        assert (section.fields, part[section.body_start :], section.alike) == (
            [],
            body,
            True,
        )

    @pytest.mark.parametrize(
        "part",
        [
            # A field with no empty line after it: a header section to some
            # readers, text to others.
            b"Content-Type: text/html",
            b"text\rContent-Type: text/html",
            b" folded first\r\n\r\nbody",
            b"X-A: b\r\nnot a field\r\n\r\nbody",
            b"X-A: b\rX-B: c\r\n\r\nbody",
            b"X-A: b\r\r\nbody",
            # A line of white space: the end of the section to some readers.
            b"X-A: b\r\n \r\n\r\nbody",
            b"X A: b\r\n\r\nbody",
            b"X-A: b\r\n--\r\n\r\nbody",
        ],
    )
    def test_not_read_alike(self, part):
        section = self._section(part)
        assert (section.fields, section.body_start, section.alike, section.nul) == (
            [],
            0,
            False,
            False,
        )

    @pytest.mark.parametrize(
        ("part", "fields", "body_start"),
        [
            (b"A: b\r\n\r\nbody", [("A", "b")], 8),
            (b"A: b\r\n\r\n", [("A", "b")], 8),
            (b"A: b\n\nbody", [("A", "b")], 6),
            (b"A: b\n  x\n\n", [("A", "b\r\n  x")], 10),
            (b"A: 1\r\n\r\nx", [("A", "1")], 8),
            # A field name may start with a digit (RFC 5322 §3.6.8).
            (b"1A: 1\r\nA: 1\r\n\r\nx", [("1A", "1"), ("A", "1")], 15),
            (b"\r\nx", [], 2),
            (b"\nx", [], 1),
        ],
    )
    def test_read(self, part, fields, body_start):
        section = self._section(part)
        assert (section.fields, section.body_start, section.alike) == (
            fields,
            body_start,
            True,
        )

    @pytest.mark.parametrize(
        "part",
        [
            # A lone CR, a line break to some readers.
            b"\rx",
            b"A: b\r\rbody",
            b"A: b\r\r",
            b"A: b\rX: y\r\rbody",
            b"A: b\n\r\r\nbody",
            b"A: b\n\rX\n\n",
            b"A: b\n\r X\n\n",
            b"A: b\r \r\rX\n\n",
            b"A: b\n \r\rX\n\n",
            b"A: b\n \rX\n\n",
            b"A: b\n \r X\n\n",
            b"A: 1\rB: 2\n\tc\r\n\r\nx",
            # Lines of white space.
            b"A: b\r \r\n\r\n",
            b"A: b\n \r\nX\n\n",
            b"A: b\n \r\n",
            b"A: b\n \n",
            b"A: b\n \n \n\nbody",
            b"A: 1\r\n \t\r\nB: 2\r\n\r\nx",
            # Lines that are not fields.
            b"A: b\n\x0cx\n\n",
            b"A: 1\r\n folded\r\nB :2\r\n\r\nx",
            b" x\r\nA: 1\r\n\r\nx",
            b"garbage\r\nA: 1\r\n\r\nx",
            b"A\x80b: 1\r\n more\r\nA: 1\r\n\r\nx",
            # No empty line.
            b"A: b\r\nC: d",
            b"A: b\r\n\r",
            b"A: 1\r\nx",
        ],
    )
    def test_edge_cases_not_read_alike(self, part):
        section = self._section(part)
        assert (section.fields, section.body_start, section.alike) == ([], 0, False)

    def test_range(self):
        data = b"\n\nA: b\n\nbody"
        section = multipart.part_section(data, 2, 8)
        assert (section.fields, section.body_start) == ([("A", "b")], 8)
        assert not multipart.part_section(b"A: b\n\nbody", 0, 5).alike

    @pytest.mark.parametrize(
        ("part", "nul"),
        [
            (b"X-A: b\x00\r\n\r\nbody", True),
            (b"X-A: b\r\n\r\nbo\x00dy", False),
            (b"X-A: b\x00", True),
            (b"text\x00", False),
            (b"\r\nX-A: b\x00", False),
        ],
    )
    def test_nul(self, part, nul):
        section = self._section(part)
        assert section.nul is nul
        assert section.alike is not nul


class TestTransferEncoding:
    @pytest.mark.parametrize(
        ("values", "name"),
        [
            (["base64"], "base64"),
            ([" Base64 "], "base64"),
            (["7bit", "7BIT"], "7bit"),
            (["Quoted-Printable"], "quoted-printable"),
            (["binary"], "binary"),
            (["Base64"], "base64"),
            (["7BIT"], "7bit"),
            (["quoted-printable"], "quoted-printable"),
            ([], None),
            (["base64;"], None),
            ([" base64;"], None),
            (["--Base-64.."], None),
            # Comments, which readers take out or not.
            (["base64 (c)"], None),
            (["(a)(b(c)) base64"], None),
            (["(a \\) b) base64"], None),
            (["ba(c)se64"], None),
            (["(" + "c" * 200 + ") base64"], None),
            (["base64 x"], None),
            (["-" * 120 + " base64"], None),
            (["-" * 121 + " base64"], None),
            # Not decoded: uuencode.
            (["x-uuencode"], None),
            (["X-UUencode"], None),
            (["x-uue"], None),
            (["uue"], None),
            # Several that differ.
            (["7bit", "base64"], None),
            (["x", "binary"], None),
        ],
    )
    def test_name(self, values, name):
        assert multipart.transfer_encoding(values) == name


class TestDecodeBase64:
    @pytest.mark.parametrize(
        "data",
        [
            b"",
            b"aGk=",
            b"aGk=\n",
            b"aGVsbG8=\r\n",
            b"aG Vs\tbG8=",
            b"aGk!=",
            b"YWJj",
            b"QUJD",
            b"QQ==",
            b"QQ==\n",
            b"  aGk=\t\n\n",
            b"aGk =",
            b"\r\n \r\n",
        ],
    )
    def test_decoded(self, data):
        expected = base64.b64decode(data.translate(None, b" \t\r\n!"))
        assert multipart.decode_base64(data) == expected

    @pytest.mark.parametrize(
        "data",
        [
            b"aGk",
            b"aGk=aGk=",
            b"aGk==",
            b"a",
            b"aG=k",
            b"====",
            b"aGk=\nhello",
            b"aGk=\r\nbG8=\r\n",
            b"a-b",
            b"Q",
            b"QQ=",
            b"QQ=\n",
            b"QQ=x",
            b"QQ==QQ==",
            b"QQ=\x80\x80x",
            b"Q!Q",
            b"QQ!=x",
            b"QQQ!=Q",
            b"Q\xff\xfeQ",
            b"=QQ",
            b"QUJD" * 50 + b"\r\n" + b"QQ=xQUJD" * 3 + b"QUJ",
        ],
    )
    def test_not_decoded(self, data):
        assert multipart.decode_base64(data) is None


class TestLooksBase64:
    """As ``rspamd_mime_data_looks_base64`` in rspamd 4.3.3."""

    @pytest.mark.parametrize(
        ("data", "looks"),
        [
            (b"aGk=", True),
            (b"Invoice\r\nPayNow\r\n", True),
            (b"  aGk=  \r\n\tbG8=\t\n\n", True),
            (b"a=b=c", True),
            (b"aGk= bG8=", False),
            (b"aGk=\r\nb-8=", False),
            (b"\xc3\xa9", False),
            (b"", False),
            (b" \t\r\n", False),
        ],
    )
    def test_looks_base64(self, data, looks):
        assert multipart.looks_base64(data) is looks


class TestDecodeQuotedPrintable:
    @pytest.mark.parametrize(
        ("data", "decoded"),
        [
            (b"caf=C3=A9", b"caf\xc3\xa9"),
            (b"a=3db", b"a=b"),
            (b"long=\r\nline", b"longline"),
            (b"long=\nline", b"longline"),
            (b"a_b", b"a_b"),
        ],
    )
    def test_decoded(self, data, decoded):
        assert multipart.decode_quoted_printable(data) == decoded
        assert binascii.a2b_qp(data) == decoded

    def test_trailing_white_space_is_kept(self):
        data = b"trailing \t\r\n"
        assert multipart.decode_quoted_printable(data) == data

    @pytest.mark.parametrize(
        "data",
        [
            b"a=",
            b"a=4",
            b"a==41",
            b"inv=\rJUNK",
            b"a= \r\nb",
            b"a=ZZ",
            # A soft line break with a lone CR.
            b"a=\r\nb=\nc=\rd",
            b"inv=\rJUNK\noice",
            b"a=\r",
            b"a===41",
            b"=4=41",
            b"=4=",
            b"=4x=41",
            b"=x",
            b"= \r\n",
            b"x=",
            b"x=4",
        ],
    )
    def test_not_decoded(self, data):
        assert multipart.decode_quoted_printable(data) is None
