"""Decoding of RFC 2047 encoded words in header values.

Only words written as RFC 2047 writes them are decoded:
``=?charset?B?base64?=`` with complete base64 groups, or
``=?charset?Q?text?=`` with the characters §4.2 allows, and spaces, which
it forbids: some senders write them, and rspamd 4.3.4, mail-parser 1.0.6,
SpamAssassin and the stdlib all decode them as spaces. A Q word with a tab
is not read: rspamd leaves it as written. A line break in a word is unfolded
into a space before (``parser.decode_rfc2047_header``), as rspamd does.
If a ``=?`` appears anywhere outside such words, readers
may not agree on where the words are, so the value is left as written,
without its words: rspamd 4.3.4 loses the words that a ``=?`` it cannot
close follows (``a =?utf-8?Q?secret?= =?utf-8?Q??= c`` is
``a =?utf-8?Q??= c`` to it).

White space between two decoded words is dropped. Consecutive words in the
same charset are decoded together, so a character split across two words
comes out whole (except in ISO-2022-JP, see ``decode``). A word is left as
written if its charset is not in ``charsets.CHARSETS`` or its bytes are
invalid in that charset. Raw bytes outside words are decoded as UTF-8,
invalid ones as U+FFFD. Control characters other than white space become
"?", in words and outside them.
"""

import binascii
import re

from . import charsets

_WORD = re.compile(
    rb'=\?([^\x00-\x20\x7f-\xff()<>@,;:"/\[\]?.=*]+)\?(?:'
    rb"[Bb]\?((?:[A-Za-z0-9+/]{4})*"
    rb"(?:[A-Za-z0-9+/]{4}|[A-Za-z0-9+/]{3}=|[A-Za-z0-9+/]{2}==))"
    rb"|[Qq]\?((?:[ !-<>@-~]|=[0-9A-Fa-f]{2})+))\?="
)
_SPACE = re.compile(rb"[ \t\r\n]*")
_Q_ESCAPE = re.compile(rb"=([0-9A-Fa-f]{2})|_")
# rspamd turns the C0 controls other than white space, and DEL, into "?" and
# keeps the C1 controls. Removing them would show "invoice" for
# "inv\x01oice", which rspamd scanned as "inv?oice", so they become "?" here
# too. White space and NEL stay: the parser makes them a space.
_CONTROL = re.compile("[\x00-\x08\x0e-\x1f\x7f-\x84\x86-\x9f]")


def raw_text(value: bytes) -> str:
    """Header bytes outside encoded words."""
    return value.decode("utf-8", "replace")


def decode(value: bytes) -> str:
    """``value`` with its encoded words decoded and its controls as "?"."""
    return controls_as_question_marks(_decoded(value))


def controls_as_question_marks(text: str) -> str:
    """``text`` with the controls rspamd shows as "?" replaced so."""
    return _CONTROL.sub("?", text)


def _decoded(value: bytes) -> str:
    words = list(_WORD.finditer(value))
    edges = [0, *(edge for word in words for edge in word.span()), len(value)]
    # The text before each word, then the text after the last one.
    gaps = [
        value[start:end] for start, end in zip(edges[::2], edges[1::2], strict=True)
    ]
    if any(b"=?" in gap for gap in gaps):
        # rspamd skips the white space after a word up to a "=?".
        kept = [gaps[0]]
        for index, gap in enumerate(gaps[1:], 1):
            rest = gap.lstrip(b" \t\r\n")
            last = index == len(gaps) - 1
            kept.append(rest if rest.startswith(b"=?") or not (rest or last) else gap)
        return raw_text(b"".join(kept))
    # Runs of words to decode together, as lists of word indexes.
    groups: list[list[int]] = []
    for index, word in enumerate(words):
        if (
            groups
            and _SPACE.fullmatch(gaps[index])
            and word[1].lower() == words[groups[-1][0]][1].lower()
            # Each ISO-2022-JP word ends with an escape back to ASCII
            # (RFC 1468), so joined words would hold two escapes in a row,
            # which charsets.decode refuses.
            and charsets.codec(word[1].decode()) != "iso2022_jp"
        ):
            groups[-1].append(index)
        else:
            groups.append([index])
    out: list[str] = []
    previous: str | None = None
    for group in groups:
        first, last = words[group[0]], words[group[-1]]
        text = _text([words[index] for index in group])
        gap = gaps[group[0]]
        joined = previous is not None and text is not None and _SPACE.fullmatch(gap)
        out.append("" if joined else raw_text(gap))
        out.append(
            raw_text(value[first.start() : last.end()]) if text is None else text
        )
        previous = text
    out.append(raw_text(gaps[-1]))
    return "".join(out)


def _text(group: list[re.Match[bytes]]) -> str | None:
    """The decoded text of words in one charset, or None if they must be
    left as written."""
    data = b"".join(
        binascii.a2b_base64(word[2])
        if word[2] is not None
        else _Q_ESCAPE.sub(
            lambda escape: bytes.fromhex(escape[1].decode()) if escape[1] else b" ",
            word[3],
        )
        for word in group
    )
    return charsets.read(data, group[0][1].decode("ascii"))
