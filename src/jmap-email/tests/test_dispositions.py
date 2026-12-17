"""Content-Disposition and attachment names (``jmap_email.dispositions``).
A name is read only from headers every reader reads alike; each input of
the rspamd 4.3.3 cases these tests held before is kept."""

import pytest

from jmap_email import dispositions


def _str(data: bytes) -> str:
    return data.decode("utf-8", "surrogateescape")


def _read(content_type: bytes, *fields: bytes) -> dispositions.Disposition:
    return dispositions.read(
        [_str(field) for field in fields],
        [_str(content_type)] if content_type else [],
    )


class TestNames:
    @pytest.mark.parametrize(
        ("content_type", "fields", "name"),
        [
            (b"application/pdf", [b'attachment; filename="a.pdf"'], "a.pdf"),
            (b"application/pdf", [b"attachment; FileName=a"], "a"),
            (b"application/pdf", [b"Inline; filename=a"], "a"),
            (b"application/pdf", [b"attachment;filename=a.pdf;"], "a.pdf"),
            (b"application/pdf", [b"attachment ; filename = a.pdf "], "a.pdf"),
            (b"application/pdf", [b"attachment; filename={a}.pdf"], "{a}.pdf"),
            (b"application/pdf", [b'attachment; filename="a\\\\b"'], "a\\b"),
            (b"application/pdf", [b'attachment; filename="a\\"b.pdf"'], 'a"b.pdf'),
            (b"application/pdf", [b'attachment; filename="\xc3\xa9.pdf"'], "\xe9.pdf"),
            (
                b"application/pdf",
                [b'attachment; filename="a\xef\xbf\xbd.pdf"'],
                "a\N{REPLACEMENT CHARACTER}.pdf",
            ),
            # RFC 2231.
            (b"application/pdf", [b"attachment; filename*=utf-8''a%41"], "aA"),
            (
                b"application/pdf",
                [b"attachment; filename*=utf-8''caf%C3%A9.pdf"],
                "caf\xe9.pdf",
            ),
            (
                b"application/pdf",
                [b"attachment; filename*=iso-8859-1''caf%E9.pdf"],
                "caf\xe9.pdf",
            ),
            (b"application/pdf", [b"attachment; filename*=''a.pdf"], "a.pdf"),
            (
                b"application/pdf",
                [b"attachment; filename*0*=utf-8''a%2E; filename*1=exe"],
                "a.exe",
            ),
            (b"application/pdf", [b"attachment; filename*0=a"], "a"),
            # An empty piece is still one.
            (
                b"application/pdf",
                [b'attachment; filename*0=a; filename*1=""; filename*2=c'],
                "ac",
            ),
            (
                b"application/pdf",
                [b"attachment; filename*0*=utf-8''%C3; filename*1*=%A9.pdf"],
                "\xe9.pdf",
            ),
            # RFC 2047 words, as Gmail and Outlook write them.
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?q?a=2Epdf?="'],
                "a.pdf",
            ),
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?B?w6k=?= =?UTF-8?Q?=2Epdf?="'],
                "\xe9.pdf",
            ),
            # A character cut between two words.
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?q?=C3?= =?utf-8?q?=A9.pdf?="'],
                "\xe9.pdf",
            ),
            # Words in two charsets.
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?q?a?= =?iso-8859-1?q?b?="'],
                "ab",
            ),
            # A name of a space is one.
            (
                b"application/pdf; name=x.exe",
                [b'attachment; filename="=?utf-8?q?_?="'],
                " ",
            ),
            # A control in a word is a "?", as in other headers.
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?q?a=01.pdf?="'],
                "a?.pdf",
            ),
            # Without a filename, the name of Content-Type.
            (b'application/pdf; name="N.pdf"', [], "N.pdf"),
            (b"application/pdf; name=n.pdf", [b"inline"], "n.pdf"),
            (b"application/pdf; name=n.pdf", [b'attachment; filename=""'], "n.pdf"),
            (b"application/pdf; filename=f.pdf; name=n.pdf", [], "n.pdf"),
            (b"application/pdf; name*=utf-8''%C3%A9.pdf", [], "\xe9.pdf"),
            # A plain value that stands in for an RFC 2231 one, with the same
            # extension (RFC 6266 §4.3): the RFC 2231 one.
            (
                b"application/pdf",
                [
                    b"attachment; filename=resume.pdf;"
                    b" filename*=utf-8''r%C3%A9sum%C3%A9.pdf"
                ],
                "r\xe9sum\xe9.pdf",
            ),
            (
                b"application/pdf",
                [
                    b"attachment; filename*=utf-8''r%C3%A9sum%C3%A9.pdf;"
                    b" filename=resume.pdf"
                ],
                "r\xe9sum\xe9.pdf",
            ),
        ],
    )
    def test_names(self, content_type, fields, name):
        read = _read(content_type, *fields)
        assert (read.filename, read.named) == (name, True)

    @pytest.mark.parametrize(
        ("fields", "name"),
        [
            ([b'attachment; filename="=?gb2312?b?1tDOxC5wZGY=?="'], "中文.pdf"),
            ([b"attachment; filename*=gbk''%D6%D0%CE%C4.pdf"], "中文.pdf"),
            ([b"attachment; filename*=gbk''%B0%A1.pdf"], "啊.pdf"),
            ([b'attachment; filename="=?gbk?q?=B0=A1.pdf?="'], "啊.pdf"),
            ([b'attachment; filename="=?big5?b?pKSk5S5wZGY=?="'], "中文.pdf"),
            ([b'attachment; filename="=?shift_jis?b?k/qWey5wZGY=?="'], "日本.pdf"),
            (
                [b'attachment; filename="=?ks_c_5601-1987?b?x9GxuS5wZGY=?="'],
                "한국.pdf",
            ),
            ([b"attachment; filename*=euc-kr''%C7%D1%B1%B9.pdf"], "한국.pdf"),
            (
                [b'attachment; filename="=?iso-2022-jp?b?GyRCRnxLXBsoQi5wZGY=?="'],
                "日本.pdf",
            ),
            ([b"attachment; filename*=iso-2022-jp''a.pdf"], "a.pdf"),
            # A vendor character of Shift_JIS (``cp932``).
            ([b"attachment; filename*=shift_jis''%FD.exe"], ".exe"),
        ],
    )
    def test_cjk_names(self, fields, name):
        read = _read(b"application/pdf", *fields)
        assert (read.filename, read.named) == (name, True)

    def test_without_content_type(self):
        assert _read(b"", b"attachment; filename=a.pdf").filename == "a.pdf"
        assert _read(b"").filename is None

    def test_two_content_types(self):
        """The rule holds when the name is in Content-Disposition."""
        disposition = dispositions.read(
            ["attachment; filename=report.pdf"],
            ["application/pdf", "application/pdf"],
        )
        assert disposition.filename is None


class TestUnnamed:
    """A part whose headers readers may read otherwise has no name."""

    @pytest.mark.parametrize(
        ("content_type", "fields"),
        [
            # A name written twice, or in two forms with other extensions.
            (b"application/pdf", [b"attachment; filename=a.pdf; filename=a.pdf"]),
            (
                b"application/pdf",
                [b"attachment; filename=a.pdf; filename*=utf-8''b.exe"],
            ),
            (
                b"application/pdf",
                [b"attachment; filename*=utf-8''b.exe; filename=a.pdf"],
            ),
            (
                b"application/pdf",
                [
                    b"attachment; filename*=utf-8''%E9; filename*=utf-8''b; filename*1=.exe"
                ],
            ),
            (b"application/pdf", [b"attachment; filename=\"\"; filename*=utf-8''a"]),
            # Pieces that do not run from 0, or repeat.
            (b"application/pdf", [b"attachment; filename*0=a; filename*2=c"]),
            (b"application/pdf", [b"attachment; filename*2=c; filename*1=b"]),
            (
                b"application/pdf",
                [b"attachment; filename*0=a; filename*1=b; filename*1=c; filename*2=d"],
            ),
            (b"application/pdf", [b"attachment; filename*0=a; filename*0*=b"]),
            (
                b"application/pdf",
                [
                    b"attachment; filename*2=c; filename*1*=iso-8859-1''b%E9;"
                    b" filename*1=x"
                ],
            ),
            # Piece numbers RFC 2231 or rspamd do not take.
            (b"application/pdf", [b"attachment; filename*00=a"]),
            (b"application/pdf", [b"attachment; filename*1000=a"]),
            (b"application/pdf", [b"attachment; filename*" + b"9" * 5000 + b"=a"]),
            (b"application/pdf", [b"attachment; filename**=a"]),
            (b"application/pdf", [b"attachment; filename*x=a"]),
            # Encoded pieces: quoted, after a plain first one, without data
            # in the first, which rspamd passes over.
            (
                b"application/pdf",
                [b"attachment; filename*0*=utf-8''a; filename*1*=\"b\"; filename*2=c"],
            ),
            (b"application/pdf", [b"attachment; filename*0=a; filename*1*=b"]),
            (b"application/pdf", [b"attachment; filename*0*=a"]),
            (b"application/pdf", [b"attachment; filename*0*=utf-8''; filename*1=b"]),
            (
                b"application/pdf; name=x.pdf",
                [b"attachment; filename*0*=GBK''; filename*1*=.exe"],
            ),
            (
                b"application/pdf",
                [b"attachment; filename*0*=utf-8''a; filename*1*=%ZZ"],
            ),
            (
                b"application/pdf",
                [b"attachment; filename*0*=utf-8''a; filename*1=\"\xc3\xa9\""],
            ),
            # An empty piece without quotes.
            (
                b"application/pdf",
                [b"attachment; filename*0=a; filename*1=; filename*2=c"],
            ),
            # A ``%`` without two hex digits.
            (b"application/pdf", [b"attachment; filename*=utf-8''a%4"]),
            (b"application/pdf", [b"attachment; filename*=utf-8''a%"]),
            (b"application/pdf", [b"attachment; filename*=utf-8''a%zz"]),
            (
                b"application/pdf",
                [b"attachment; filename*=utf-8''%ZZ.exe; filename=a.pdf"],
            ),
            # No charset, or no data.
            (b"application/pdf", [b"attachment; filename*=a.pdf"]),
            (b"application/pdf", [b"attachment; filename*=utf-8''"]),
            (b"application/pdf", [b"attachment; filename*=\"utf-8''a\""]),
            # Charsets not read here, or data that does not read in its
            # charset.
            (b"application/pdf", [b"attachment; filename*=%zz'en'a"]),
            (b"application/pdf", [b"attachment; filename*=utf-7''a+AOk-.pdf"]),
            (b"application/pdf", [b"attachment; filename*=iso-2022-kr''a.pdf"]),
            (b"application/pdf", [b"attachment; filename*=hz-gb-2312''%E9.pdf"]),
            (b"application/pdf", [b"attachment; filename*=x-bogus''%E9.pdf"]),
            (b"application/pdf", [b"attachment; filename*=x-foo''%E9t%E9.exe"]),
            (
                b"application/pdf",
                [b"attachment; filename*=x-user-defined''%E9.pdf"],
            ),
            (
                b"application/pdf",
                [b"attachment; filename*=utf-16be''%00a%00.%00p%00d%00f"],
            ),
            (b"application/pdf", [b"attachment; filename*=us-ascii''%E9.pdf"]),
            (b"application/pdf", [b"attachment; filename*=utf-8''%E9t%E9.exe"]),
            (b"application/pdf", [b"attachment; filename*0*=utf-8''%E9; filename*1=b"]),
            (
                b"application/pdf",
                [b"attachment; filename*=windows-1252''a%81%80.pdf"],
            ),
            # A lead byte without its trail byte.
            (b"application/pdf", [b"attachment; filename*=shift_jis''%81.exe"]),
            # ISO-2022-JP: ".pdf" read as JIS X 0208 pairs, which are none,
            # and a byte past ASCII.
            (
                b"application/pdf",
                [b'attachment; filename="=?iso-2022-jp?b?GyRCRnxLXC5wZGY=?="'],
            ),
            (b"application/pdf", [b"attachment; filename*=iso-2022-jp''%E9.exe"]),
            (b"application/pdf", [b'attachment; filename="=?gbk?q?=80.exe?="']),
            (b"application/pdf", [b'attachment; filename="=?hz-gb-2312?q?a?="']),
            (b"application/pdf", [b'attachment; filename="\xe9.pdf"']),
            (b"application/pdf", [b"attachment; filename*1=\xe9\xe8; filename*2=c"]),
            # rspamd's grammar stops at a character cut short.
            (
                b"application/pdf",
                [b'attachment; filename*0="\xe4\xb8"; filename*1="\xad.PDF"'],
            ),
            # Controls, which rspamd reads as "?".
            (b"application/pdf", [b"attachment; filename*=utf-8''a%09b%01.pdf"]),
            (b"application/pdf", [b"attachment; filename*=iso-8859-1''a%85.pdf"]),
            (b"application/pdf", [b'attachment; filename="=?utf-8?q?a=0A.pdf?="']),
            # Words: among other text, that do not decode, or not words to
            # every reader.
            (b"application/pdf", [b'attachment; filename="a =?utf-8?q?b?=.pdf"']),
            (b"application/pdf", [b'attachment; filename="a=?b.pdf"']),
            (b"application/pdf", [b'attachment; filename="=?utf-8?B?YQ?="']),
            (b"application/pdf", [b'attachment; filename="=?utf-8?Q?a=ZZ?="']),
            (b"application/pdf", [b'attachment; filename="=?utf-8?Q?a=?="']),
            (b"application/pdf", [b'attachment; filename="=?utf-8*en?Q?a?="']),
            (b"application/pdf", [b'attachment; filename="=?iso-8859-9?B??="']),
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?B??= =?utf-8?q?x.pdf?="'],
            ),
            (
                b"application/pdf",
                [b'attachment; filename="=?utf-8?q?=3D=3Fa?="'],
            ),
            # Not as RFC 2045 writes a field.
            (b"application/pdf", [b"attachment; filename=my file.pdf"]),
            (b"application/pdf", [b"attachment; filename=report.pdf .exe"]),
            (b"application/pdf", [b'attachment; filename="a" b']),
            (b"application/pdf", [b'attachment; "filename"=a']),
            (b"application/pdf", [b"attachment; filename="]),
            (b"application/pdf", [b"attachment; filename=\xc3\xa9.pdf"]),
            (b"application/pdf", [b"attachment; filename=a;; b=c"]),
            (b"application/pdf", [b"attachment (c); filename (x) = (y) a.pdf (z)"]),
            (b"application/pdf", [b"attachment; filename (c) = (d) a"]),
            (
                b"application/pdf; name=n.pdf",
                [b"attachment; filename=(((((((((x)))))))))a.pdf"],
            ),
            (
                b"application/pdf; name=n.pdf",
                [b"attachment; filename=((((((((((x))))))))))a.pdf"],
            ),
            # rspamd reads a tab as no white space.
            (b"application/pdf", [b'attachment;\tfilename="a.pdf"']),
            (b"application/pdf", [b'attachment; filename="a\tb.pdf"']),
            (b"application/pdf", [b'attachment; x="a\tb"; filename=a.pdf']),
            # A field rspamd passes over, then one it reads: readers that
            # take the first or the last read another.
            (b"application/pdf; name=n.pdf", [b"x y", b"attachment; filename=b.pdf"]),
            (b"application/pdf; name=n.pdf", [b"x y"]),
            (b"application/pdf", [b"attachment; filename=a", b"attachment"]),
            # A filename not read, then a name of Content-Type that is: rspamd
            # may check another.
            (
                b"application/pdf; name=x.pdf",
                [b"attachment; filename*=utf-8''%E9.exe"],
            ),
            (
                b"application/pdf; name=n.pdf",
                [b"attachment; filename*=x-bogus''%E9.pdf"],
            ),
            (
                b"application/pdf; name*=utf-8''%E9.pdf",
                [b"attachment; filename*1=b.exe"],
            ),
            # Content-Type: a ``filename`` there, or a field that does not
            # read.
            (b'application/pdf; filename="\xc4\xb0A.PDF"', []),
            (b'application/pdf; filename="\xc8\xbaB.PDF"', []),
            (b"application/pdf; name=my file.pdf", []),
            (b"application/pdf; name=a.pdf name=b.exe", []),
            (b"application/pdf; name*=utf-7''a.pdf", [b"attachment"]),
            (b"application/pdf; name*=iso-2022-kr''a.pdf", [b"attachment"]),
        ],
    )
    def test_no_name(self, content_type, fields):
        read = _read(content_type, *fields)
        assert (read.filename, read.named) == (None, True)

    def test_several_content_types(self):
        read = dispositions.read(
            ["attachment"], ["application/pdf; name=a.pdf", "text/plain"]
        )
        assert (read.filename, read.named) == (None, True)

    @pytest.mark.parametrize(
        ("content_type", "fields"),
        [
            (b"application/pdf", []),
            (b"application/pdf", [b"attachment"]),
            (b"application/pdf", [b"attachment; size=3"]),
        ],
    )
    def test_none_written(self, content_type, fields):
        read = _read(content_type, *fields)
        assert (read.filename, read.named) == (None, False)

    @pytest.mark.parametrize(
        "field",
        [
            b'form-data; name="upload"',
            b"; filename=a.pdf",
            b"attachment; x-Name=1",
        ],
    )
    def test_a_field_that_mentions_a_name_makes_an_attachment(self, field):
        """Whether read or not: such a part is not text to show."""
        assert _read(b"text/plain", field).named is True


class TestDispositionType:
    @pytest.mark.parametrize(
        ("fields", "kind"),
        [
            ([b"attachment"], "attachment"),
            ([b"INLINE"], "inline"),
            ([b"Inline; filename=a"], "inline"),
            ([b"inline;"], "inline"),
            # RFC 2183 §2.8, and rspamd: a type not known is an attachment.
            ([b"form-data; name=x"], "attachment"),
            ([b"form-data"], "attachment"),
            ([b"x-foo"], "attachment"),
            # So is a field that does not read, or two.
            ([b""], "attachment"),
            ([b"x y"], "attachment"),
            ([b"; filename=a.pdf"], "attachment"),
            ([b"(c) inline (d)"], "attachment"),
            ([b"((((((((((x))))))))))inline"], "attachment"),
            ([b"inline;=", b"inline"], "attachment"),
            ([b"inline", b"inline"], "attachment"),
            ([b"inline;\tfilename=a"], "attachment"),
            ([], None),
        ],
    )
    def test_type(self, fields, kind):
        assert _read(b"application/pdf", *fields).type == kind


class TestEveryName:
    @pytest.mark.parametrize(
        ("content_type", "fields", "names"),
        [
            (
                b"application/pdf; name=a.pdf",
                [b"attachment; filename=a.pdf"],
                {"a.pdf"},
            ),
            (
                b'application/pdf; name="\xc3\xa9.pdf"',
                [b"attachment; filename*=utf-8''%C3%A9.pdf"],
                {"\xe9.pdf"},
            ),
            (
                b"application/pdf",
                [b"attachment; filename=a.pdf; filename*=utf-8''b.exe"],
                {"a.pdf", "b.exe"},
            ),
            (
                b"application/pdf",
                [b"attachment; filename*0*=utf-8''a%2E; filename*1=exe"],
                {"a.exe"},
            ),
            # The first of each piece.
            (
                b"application/pdf",
                [b"attachment; filename*1=b; filename*0=a; filename*0=c"],
                {"ab"},
            ),
            (b"application/pdf", [b"attachment; filename=a", b"x y"], {"a"}),
            (b"application/pdf", [b'attachment; filename=""'], set()),
            (
                b"application/pdf",
                [b"attachment; filename*=gbk''%B0%A1.pdf"],
                {"啊.pdf"},
            ),
            (
                b"application/pdf",
                [b'attachment; filename="=?gbk?q?=B0=A1.pdf?="'],
                {"啊.pdf"},
            ),
            (b"application/pdf", [b"attachment; filename*=x-bogus''%E9.pdf"], set()),
            (
                b"application/pdf",
                [b"attachment; filename*=hz-gb-2312''%E9.pdf"],
                set(),
            ),
            (b"application/pdf", [b"attachment; filename*=x-foo''%E9.exe"], set()),
            # Each value, each field.
            (b"application/pdf; name=r.pdf; name=r.exe", [], {"r.pdf", "r.exe"}),
            (
                b"application/pdf",
                [b"attachment; filename=r.pdf", b"attachment; filename=r.exe"],
                {"r.pdf", "r.exe"},
            ),
            # Not from a field that does not read.
            (b"application/pdf; name=r.pdf name=r.exe", [], set()),
            (b"application/pdf", [b"attachment; filename=report.pdf .exe"], set()),
        ],
    )
    def test_names(self, content_type, fields, names):
        assert (
            dispositions.names([_str(field) for field in fields], [_str(content_type)])
            == names
        )

    def test_several_content_types(self):
        assert dispositions.names(
            [], ['text/plain; name="\xe9.pdf"', 'text/plain; name="\xe8.pdf"']
        ) == {"\xe9.pdf", "\xe8.pdf"}

    def test_without_content_type(self):
        assert dispositions.names(["attachment; filename=a"], []) == {"a"}


class TestServedName:
    @pytest.mark.parametrize(
        ("filename", "served"),
        [
            ("report.pdf", "report.pdf"),
            ("a.EXE", "a.EXE"),
            ("a.exe ", "a.exe"),
            ("caf\xe9", "caf\xe9"),
            # Sanitizing makes an extension rspamd did not check.
            (
                "a.\N{FULLWIDTH LATIN SMALL LETTER E}"
                "\N{FULLWIDTH LATIN SMALL LETTER X}\N{FULLWIDTH LATIN SMALL LETTER E}",
                "a_exe",
            ),
            ("a.ex\N{ZERO WIDTH SPACE}e", "a_exe"),
            ("a.e\N{ONE DOT LEADER}xe", "a_e_xe"),
            ("a.exe::$DATA", "a_exe__$DATA"),
            ("a\N{ONE DOT LEADER}exe", "a_exe"),
            # Or none where rspamd checked one: nothing to change.
            ("a%2eexe", "a%2eexe"),
            ("...", None),
        ],
    )
    def test_served(self, filename, served):
        assert dispositions.served_name(filename) == served

    def test_extension_cut_by_the_length_limit(self):
        """Cut to 255 characters, an extension longer than 10 is another
        extension: no dot is left."""
        served = dispositions.served_name("x.exe" + "e" * 300)
        assert served is not None and "." not in served


class TestCheckedExtension:
    @pytest.mark.parametrize(
        ("filename", "extension"),
        [
            ("a.pdf", b"pdf"),
            ("a.PDF", b"pdf"),
            ("a", None),
            ("a.tar.gz", b"gz"),
            ("a.exe. . ", b"exe"),
            ("a.exe::$DATA", b"exe"),
            ("a.exe::$data . ::$DATA", b"exe"),
            # A control is a "?" before the end is cleaned.
            ("a.exe\x7f", b"exe?"),
            ("a.exe\x00", b"exe?"),
            ("a%2eexe", b"exe"),
            ("a%2", None),
            ("a.\xe9", b"??"),
            ("a.ex\te", b"ex\te"),
            ("a.", None),
            (".", None),
            # The end of a long name.
            ("a." + "b" * 2000, None),
            ("b" * 1023 + ".exe", b"exe"),
        ],
    )
    def test_extension(self, filename, extension):
        assert dispositions.checked_extension(filename) == extension
