"""The charsets we decode text in.

rspamd 4.3.4 decodes text with ICU 76, we decode it with Python's codecs.
The two can disagree on some bytes. ``CHARSETS`` maps a lowercased charset
label to a Python codec that never produces an ASCII character where ICU
does not, so a word, a link or a file extension cannot appear in our
text without rspamd having seen it. ``tests/test_charsets.py`` pins ICU's
output for the tricky cases. Text in a charset not listed is not shown.
"""

import codecs
import re

# Labels rspamd decodes as UTF-8 (or as its ``fallback_charset`` when the
# bytes are not valid UTF-8): no label, US-ASCII, UTF-8, and the labels it
# does not recognize that real mail uses.
UTF8 = "utf-8"

CHARSETS = {
    "": UTF8,
    "us-ascii": UTF8,
    "ascii": UTF8,
    "ansi_x3.4-1968": UTF8,
    "default": UTF8,
    "utf-8": UTF8,
    "utf8": UTF8,
    "unknown-8bit": UTF8,
    "x-unknown": UTF8,
    "unknown": UTF8,
    "iso-8859-1": "latin-1",
    "latin1": "latin-1",
    "iso-8859-2": "iso8859-2",
    "iso-8859-3": "iso8859-3",
    "iso-8859-4": "iso8859-4",
    "iso-8859-5": "iso8859-5",
    "iso-8859-6": "iso8859-6",
    "iso-8859-7": "iso8859-7",
    "iso-8859-8": "iso8859-8",
    "iso-8859-8-i": "iso8859-8",
    "iso-8859-9": "iso8859-9",
    "iso-8859-10": "iso8859-10",
    "iso-8859-11": "iso8859-11",
    "iso-8859-13": "iso8859-13",
    "iso-8859-14": "iso8859-14",
    "iso-8859-15": "iso8859-15",
    "iso-8859-16": "iso8859-16",
    "windows-1250": "cp1250",
    "windows-1251": "cp1251",
    "windows-1252": "cp1252",
    "windows-1253": "cp1253",
    "windows-1254": "cp1254",
    "windows-1255": "cp1255",
    "windows-1256": "cp1256",
    "windows-1257": "cp1257",
    "windows-1258": "cp1258",
    "cp1250": "cp1250",
    "cp1251": "cp1251",
    "cp1252": "cp1252",
    "windows-874": "cp874",
    "tis-620": "tis-620",
    "koi8-r": "koi8-r",
    "koi8-u": "koi8-u",
    "gb2312": "gb2312",
    "gbk": "gbk",
    "gb18030": "gb18030",
    "big5": "cp950",
    "shift_jis": "cp932",
    "euc-kr": "euc_kr",
    "ks_c_5601-1987": "cp949",
    "iso-2022-jp": "iso2022_jp",
}

# Other labels rspamd reads with the converter of a label above.
_ALIASES = {
    "us-ascii": ["ansi_x3.4-1986", "iso-646-us", "iso646-us", "646"],
    "utf-8": ["'utf-8'", "utf_8", "utf8mb4", "x-utf-8", "unicode-1-1-utf-8"],
    "iso-8859-1": [
        "iso8859-1",
        "iso_8859-1",
        "iso_8859-1:1987",
        "iso88591",
        "8859_1",
        "latin-1",
        "l1",
        "cp819",
    ],
    "iso-8859-2": ["iso8859-2", "iso_8859-2", "latin2", "latin-2"],
    "iso-8859-5": ["iso8859-5", "iso_8859-5"],
    "iso-8859-7": ["iso8859-7", "iso_8859-7", "greek"],
    "iso-8859-9": ["iso8859-9", "iso_8859-9", "latin5"],
    "iso-8859-15": ["iso8859-15", "iso_8859-15", "iso885915", "latin9", "latin-9"],
    "windows-1250": ["windows1250", "cp-1250", "x-cp1250"],
    "windows-1251": ["windows1251", "cp-1251", "x-cp1251"],
    "windows-1252": ["windows1252", "windows_1252", "cp-1252", "x-cp1252"],
    "windows-1253": ["cp1253"],
    "windows-1254": ["cp1254"],
    "windows-1255": ["cp1255"],
    "windows-1256": ["cp1256"],
    "windows-1257": ["cp1257"],
    "windows-1258": ["cp1258"],
    "tis-620": ["tis620"],
    "koi8-r": ["koi8r", "koi8_r", "koi8"],
    "gb2312": ["gb-2312", "euc-cn", "csgb2312"],
    "gb18030": ["gb-18030"],
    "big5": ["big-5", "x-x-big5"],
    "shift_jis": [
        "shift-jis",
        "sjis",
        "x-sjis",
        "ms_kanji",
        "windows-31j",
        "ms932",
        "csshiftjis",
    ],
    "euc-kr": ["euckr", "ksc5601"],
}
CHARSETS |= {
    alias: CHARSETS[label] for label, aliases in _ALIASES.items() for alias in aliases
}

_MULTIBYTE = frozenset(
    {"gb2312", "gbk", "gb18030", "cp950", "cp932", "euc_kr", "cp949"}
)


def codec(label: str) -> str | None:
    """The Python codec for ``label``, or None if we do not decode it."""
    return CHARSETS.get(label.lower())


def read(data: bytes, label: str) -> str | None:
    """``data`` decoded from charset ``label``, or None if the label is not
    in ``CHARSETS`` or the bytes are not valid in that charset."""
    codec_name = codec(label)
    if codec_name is None or _iso_2022_jp_unsafe(data, codec_name):
        return None
    # Strict: a U+FFFD the sender wrote is text, not a decoding error.
    try:
        return data.decode(codec_name)
    except UnicodeDecodeError:
        return None


def decode(data: bytes, codec_name: str) -> str | None:
    """``data`` decoded with ``codec_name`` (a value of ``CHARSETS``),
    invalid bytes replaced by U+FFFD. None if the text must not be shown.

    In a multibyte charset, an invalid lead byte (0x81 to 0xFE) also
    swallows the byte after it, as ICU does when that may be a trail byte:
    otherwise it could come out as an ASCII character ICU never produced.
    ICU keeps the others, where a character is missing here.

    ISO-2022-JP is not shown if it holds a non-ASCII byte, an escape RFC
    1468 does not define, two escapes in a row, SO, SI, or anything but
    pairs of printable bytes in kanji (ICU is back in ASCII after a line
    break): ICU decodes those differently.
    """
    if _iso_2022_jp_unsafe(data, codec_name):
        return None
    if codec_name in _MULTIBYTE:
        return data.decode(codec_name, _MULTIBYTE_ERRORS)
    return data.decode(codec_name, "replace")


_ISO_2022_JP_UNSAFE = re.compile(
    rb"[\x0e\x0f\x80-\xff]|\x1b(?!\(B|\(J|\$@|\$B)|\x1b(?:\(B|\(J|\$@|\$B)\x1b"
    rb"|\x1b\$[@B](?!(?:[\x21-\x7e]{2})*+(?:\x1b|[\r\n]*\Z))"
)


def _iso_2022_jp_unsafe(data: bytes, codec_name: str) -> bool:
    return codec_name == "iso2022_jp" and bool(_ISO_2022_JP_UNSAFE.search(data))


def _with_next_byte(error: UnicodeError) -> tuple[str, int]:
    if not isinstance(error, UnicodeDecodeError):
        raise error
    end = error.end
    if end - error.start == 1 and 0x81 <= error.object[error.start] <= 0xFE:
        end = min(end + 1, len(error.object))
    return "\N{REPLACEMENT CHARACTER}", end


_MULTIBYTE_ERRORS = "jmap_email.with_next_byte"
codecs.register_error(_MULTIBYTE_ERRORS, _with_next_byte)
