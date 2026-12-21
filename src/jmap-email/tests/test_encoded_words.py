"""RFC 2047 encoded words (``jmap_email.encoded_words``)."""

import pytest

from jmap_email import encoded_words


class TestDecode:
    @pytest.mark.parametrize(
        ("value", "text"),
        [
            (b"=?utf-8?Q?caf=C3=A9?=", "caf\xe9"),
            (b"=?UTF-8?q?a_b?=", "a b"),
            (b"=?utf-8?B?Y2Fmw6k=?=", "caf\xe9"),
            (b"Re: =?utf-8?B?Y2Fmw6k=?= x", "Re: caf\xe9 x"),
            (b"=?iso-8859-1?Q?caf=E9?=", "caf\xe9"),
            (b"=?shift_jis?B?gqA=?=", "あ"),
            # White space between two words is dropped (RFC 2047 §6.2).
            (b"=?utf-8?Q?a?= \r\n =?iso-8859-1?Q?b?=", "ab"),
            # Words of one charset are read together: a character cut
            # between two.
            (b"=?utf-8?B?4pw=?= =?utf-8?B?kw==?=", "✓"),
            (b"=?utf-8?Q?=E2=9C?= =?UTF-8?Q?=93?=", "✓"),
            # In ISO-2022-JP, each word on its own (RFC 1468).
            (
                b"=?iso-2022-jp?B?GyRCRnwbKEI=?= =?iso-2022-jp?B?GyRCS1wbKEI=?=",
                "日本",
            ),
            # Spaces in a Q word, which RFC 2047 §4.2 forbids: every reader we
            # know decodes them.
            (b"=?UTF-8?Q?FISCALITE LOCALE - Mise?=", "FISCALITE LOCALE - Mise"),
            (b"=?windows-1252?Q?Relev=E9 ?= x", "Relev\xe9  x"),
            (b"=?utf-8?Q? ?=", " "),
            (b"=?utf-8?Q? a?=", " a"),
            (b"=?utf-8?Q?a  b?=", "a  b"),
            (b"=?utf-8?Q?a_b c?=", "a b c"),
            (b"=?utf-8?Q?caf=C3=A9 au lait?= ok", "caf\xe9 au lait ok"),
            (b"=?utf-8?Q?a b?= =?utf-8?Q?c?=", "a bc"),
            (b"=?utf-8?Q?a b?=\r\n =?utf-8?Q?c d?=", "a bc d"),
            # The word ends at the first "?=".
            (b"=?utf-8?Q?a ?= b?=", "a  b?="),
            # Encoded white space is kept; NEL too.
            (b"=?utf-8?Q?a=09b=0Ac?=", "a\tb\nc"),
            (b"=?utf-8?Q?a=C2=85b?=", "a\x85b"),
            # A U+FFFD the sender wrote.
            (b"=?utf-8?q?a=EF=BF=BDb?=", "a\N{REPLACEMENT CHARACTER}b"),
            # Raw bytes outside words are UTF-8.
            (b"caf\xc3\xa9", "caf\xe9"),
            (b"caf\xe9", "caf\N{REPLACEMENT CHARACTER}"),
            (b"", ""),
        ],
    )
    def test_decoded(self, value, text):
        assert encoded_words.decode(value) == text

    @pytest.mark.parametrize(
        "value",
        [
            # A charset not read here, or text that does not read in its.
            b"=?x-bogus?Q?a?=",
            b"=?utf-16?B?AGE=?=",
            b"=?utf-8?Q?caf=E9?=",
            # Base64 not in its canonical form.
            b"=?utf-8?B?YQ?=",
            b"=?utf-8?B?YQ=?=",
            b"=?utf-8?B?Y Q==?=",
            # A tab or another control in a Q word: rspamd leaves it as
            # written, mail-parser decodes it.
            b"=?utf-8?Q?a\tb?=",
            b"=?utf-8?Q?a\x0bb?=",
            # A space in a charset.
            b"=?utf 8?Q?a?=",
            # A "=" without two hex digits, with spaces: rspamd reads "a b=".
            b"=?utf-8?Q?a b=?=",
            # Not words: Q text with "?", a "=" without two hex digits, a
            # language (RFC 2231 §5), no text.
            b"=?utf-8?Q?a=ZZ?=",
            b"=?utf-8*en?Q?a?=",
            b"=?utf-8?Q??=",
            b"=?utf-8?X?a?=",
        ],
    )
    def test_kept_as_written(self, value):
        assert encoded_words.decode(value) == value.decode()

    @pytest.mark.parametrize(
        "value,text",
        [
            # Controls other than white space, in words and outside them, as
            # rspamd shows them.
            (b"=?utf-8?Q?a=00b?=", "a?b"),
            (b"=?utf-8?Q?a=1Bb?=", "a?b"),
            (b"=?utf-8?Q?a=7Fb?=", "a?b"),
            (b"=?utf-8?Q?a=C2=9Bb?=", "a?b"),
            (b"=?iso-8859-1?Q?a=99b?=", "a?b"),
            (b"a\x01b \x1b[31m", "a?b ?[31m"),
            (b"a\xc2\x80b", "a?b"),
        ],
    )
    def test_controls_become_question_marks(self, value, text):
        assert encoded_words.decode(value) == text

    def test_a_word_not_read_keeps_the_space_after_it(self):
        assert (
            encoded_words.decode(b"=?x-bogus?Q?a?= =?utf-8?Q?b?= =?utf-8?Q?c?=")
            == "=?x-bogus?Q?a?= bc"
        )

    @pytest.mark.parametrize(
        ("value", "text"),
        [
            # A "=?" starting no word: a reader may read up to the next "?="
            # as one, and rspamd 4.3.3 loses the words before one it cannot
            # close ("a =? c", "a =?utf-8?Q??= c" to it), and the white
            # space after them.
            (b"a =?utf-8?Q?b?= =? c", "a =? c"),
            (b"a =?utf-8?Q?secret?= =?utf-8?Q??= c", "a =?utf-8?Q??= c"),
            (
                b"a\r\n =?utf-8?Q?b?=\r\n =?utf-8?Q?c?=\r\n =?utf-8?Q??= d",
                "a\r\n =?utf-8?Q??= d",
            ),
            (b"a =?utf-8?Q?b?= c =? d", "a  c =? d"),
            (b"a =?utf-8?Q?b?= =?", "a =?"),
            (b"=?utf-8?Q?a=ZZ?= =?utf-8?Q?b?=", "=?utf-8?Q?a=ZZ?= "),
            (b"=?=?utf-8?Q?b?=", "=?"),
            # Words with spaces too.
            (b"x =?utf-8?Q?secret word?= =?utf-8?Q??= c", "x =?utf-8?Q??= c"),
            (b"=?utf-8?Q?a b?= =?", "=?"),
            (b"=?utf-8?Q?a =?utf-8?Q?b?=", "=?utf-8?Q?a "),
        ],
    )
    def test_a_value_with_another_start_shows_no_word(self, value, text):
        assert encoded_words.decode(value) == text


def test_raw_text():
    assert encoded_words.raw_text(b"a\xff") == "a\N{REPLACEMENT CHARACTER}"
