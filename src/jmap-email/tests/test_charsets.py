"""Charsets (``jmap_email.charsets``)."""

import codecs
import re

import pytest

from jmap_email import charsets


def _ascii_runs_in(ours: str, icu: str) -> bool:
    """Each run of printable ASCII, tab or line break of ``ours`` is in
    ``icu``, in order: what is shown, rspamd scanned."""
    position = 0
    for run in re.findall(r"[\t\n\r\x20-\x7e]+", ours):
        found = icu.find(run, position)
        if found < 0:
            return False
        position = found + len(run)
    return True


class TestCodec:
    def test_every_codec_is_python_s(self):
        for codec in set(charsets.CHARSETS.values()):
            codecs.lookup(codec)

    def test_labels_are_lowercase(self):
        assert all(label == label.lower() for label in charsets.CHARSETS)

    @pytest.mark.parametrize(
        ("label", "codec"),
        [
            ("", charsets.UTF8),
            ("US-ASCII", charsets.UTF8),
            ("unknown-8bit", charsets.UTF8),
            ("Windows-1252", "cp1252"),
            ("ISO-8859-1", "latin-1"),
            ("Shift_JIS", "cp932"),
            ("big5", "cp950"),
            ("iso-2022-jp", "iso2022_jp"),
            ("ISO8859-1", "latin-1"),
            ("iso_8859-15", "iso8859-15"),
            ("'utf-8'", charsets.UTF8),
            ("cp1256", "cp1256"),
            ("x-sjis", "cp932"),
        ],
    )
    def test_known(self, label, codec):
        assert charsets.codec(label) == codec

    @pytest.mark.parametrize(
        "label",
        [
            "x-bogus",
            "utf-16",
            "utf-7",
            "iso-2022-kr",
            "hz-gb-2312",
            "euc-jp",
            "ibm437",
            # Not aliases for rspamd: unknown to it, or read with another
            # converter than windows-1252, gb2312, shift_jis or big5.
            "win-1252",
            "ansi",
            "gb_2312-80",
            "cp932",
            "cp950",
        ],
    )
    def test_not_read(self, label):
        assert charsets.codec(label) is None
        assert charsets.read(b"a", label) is None


class TestRead:
    def test_text(self):
        assert charsets.read(b"caf\xe9", "iso-8859-1") == "caf\xe9"
        assert charsets.read(b"caf\xc3\xa9", "UTF-8") == "caf\xe9"

    def test_a_replacement_character_the_sender_wrote(self):
        assert charsets.read(b"a\xef\xbf\xbd", "utf-8") == "a\N{REPLACEMENT CHARACTER}"

    @pytest.mark.parametrize(
        ("data", "label"),
        [(b"caf\xe9", "utf-8"), (b"\x81", "windows-1252"), (b"\xb0", "gb2312")],
    )
    def test_data_that_does_not_read(self, data, label):
        assert charsets.read(data, label) is None


# What ICU 76 reads with the converter rspamd 4.3.4 takes for each label
# (PyICU, ``icu.UnicodeString(data, converter, "replace")``).
_ICU = [
    ("gbk", b"\x81.exe", "\N{REPLACEMENT CHARACTER}.exe"),
    ("gbk", b"\x81\x7f.exe", "\N{REPLACEMENT CHARACTER}\x7f.exe"),
    ("gbk", b"\xff.exe", ".exe"),
    ("gbk", b"\x80.exe", "\N{EURO SIGN}.exe"),
    ("gbk", b"\xb0\xa1.exe", "啊.exe"),
    ("big5", b"\x81.exe", "\N{REPLACEMENT CHARACTER}.exe"),
    ("big5", b"\xa4@.exe", "一.exe"),
    ("shift_jis", b"\x85Aclick", "\N{REPLACEMENT CHARACTER}click"),
    ("shift_jis", b"\x81.exe", "\x1a.exe"),
    ("shift_jis", b"\x82\xa0.exe", "あ.exe"),
    ("shift_jis", b"\xa0.exe", "\x1a.exe"),
    ("euc-kr", b"\xc7.exe", "\x1a.exe"),
    ("euc-kr", b"\xc7\xd1.exe", "한.exe"),
    ("ks_c_5601-1987", b"\x81.exe", "\x1a.exe"),
    ("gb18030", b"\x810.exe", "\N{REPLACEMENT CHARACTER}0.exe"),
    ("gb18030", b"\x810\x810.exe", "\x80.exe"),
    ("gb2312", b"\xb0.exe", "\x1a.exe"),
    ("iso-2022-jp", b'\x1b$B$"\x1b(B.exe', "あ.exe"),
    ("iso-2022-jp", b"\x1b(J\\.exe", "\N{YEN SIGN}.exe"),
    ("windows-1252", b"\x81\x80.exe", "\x81\N{EURO SIGN}.exe"),
    ("tis-620", b"\xff.exe", "\xa0.exe"),
    ("koi8-r", b"\xc1.exe", "а.exe"),
]


class TestDecode:
    @pytest.mark.parametrize(("label", "data", "icu"), _ICU)
    def test_ascii_shown_is_ascii_icu_reads(self, label, data, icu):
        codec = charsets.codec(label)
        assert codec is not None
        text = charsets.decode(data, codec)
        assert text is not None
        assert _ascii_runs_in(text, icu)

    def test_gb18030_four_bytes(self):
        assert charsets.decode(b"\x810\x810.exe", "gb18030") == "\x80.exe"

    @pytest.mark.parametrize("codec", ["gbk", "cp950", "cp932", "euc_kr", "gb2312"])
    def test_a_lead_byte_takes_the_next_byte(self, codec):
        """ICU reads a lead byte and the byte after it as one character
        (``_ICU``): without the rule, the second could be a dot that makes
        an extension rspamd did not see."""
        assert charsets.decode(b"\x81.exe", codec) == "\N{REPLACEMENT CHARACTER}exe"

    def test_a_lead_byte_at_the_end(self):
        assert charsets.decode(b"a\x81", "gbk") == "a\N{REPLACEMENT CHARACTER}"

    @pytest.mark.parametrize(
        "data",
        [
            b"\x1b$Ba\x80",
            # SO and SI, which ICU reads as shifts.
            b"a\x0eb\x0fc",
            # Escapes RFC 1468 does not define, or one after another.
            b"\x1b$(Da\x1b(B",
            b"\x1b(Ia",
            b"\x1b$B\x1b(Ba",
            # Kanji after a line break, a space or half a character.
            b'\x1b$B$"\n$"\x1b(B',
            b'\x1b$@$"\r\n$"\x1b(B',
            b'\x1b$B$" $"\x1b(B',
            b'\x1b$B$"$\x1b(Ba',
        ],
    )
    def test_iso_2022_jp_not_read_alike(self, data):
        assert charsets.decode(data, "iso2022_jp") is None

    @pytest.mark.parametrize(
        ("data", "text"),
        [
            (b'\x1b$B$"\x1b(B\r\n\x1b$B$"$"\x1b(J a', "あ\r\nああ a"),
            # Not back in ASCII at the end.
            (b'a\x1b$B$"\r\n', "aあ\r\n"),
        ],
    )
    def test_iso_2022_jp_read_alike(self, data, text):
        assert charsets.decode(data, "iso2022_jp") == text

    def test_single_byte(self):
        assert charsets.decode(b"caf\xe9", "cp1252") == "caf\xe9"
        assert charsets.decode(b"\x81", "cp1252") == "\N{REPLACEMENT CHARACTER}"

    def test_the_error_handler_refuses_encoding_errors(self):
        with pytest.raises(UnicodeEncodeError):
            "\udc80".encode("gbk", "jmap_email.with_next_byte")
