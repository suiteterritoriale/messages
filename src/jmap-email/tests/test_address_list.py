"""Address-list parsing: pinned behaviour, exhaustive enumeration, and
property tests against oracles that share no code with the parser.

The oracles:

- ``_lex``, a lexer of quoted-strings, comments and domain-literals
  written for these tests. With it: an address never comes from a comment
  or a quoted display name, one entry never gives two mailboxes, and an
  address written before an angle-addr of the same entry never comes out.
- The ``address_lists`` generator, which knows the mailboxes it wrote.
- ``email._header_value_parser``, the stdlib RFC 5322 parser, on inputs
  that use only syntax it reads.

Then pinned cases, and fuzzing on any text for crashes.

Run the deep versions with: pytest -m fuzz tests/test_address_list.py
(``ADDRESS_ENUM_DEPTH`` and ``FUZZ_EXAMPLES`` set how deep).
"""

import base64
import inspect
import itertools
import os
import re
import time
from email import _header_value_parser as stdlib_parser
from email.utils import getaddresses

import pytest
from hypothesis import HealthCheck, example, given, settings
from hypothesis import strategies as st

from jmap_email import (
    ascii_lower,
    format_address,
    is_valid_addr_spec,
    parse_address,
    parse_addresses,
    parse_email,
    single_from_address,
)
from jmap_email.parser import _has_malformed_address

FUZZ_SETTINGS = {
    "max_examples": int(os.environ.get("FUZZ_EXAMPLES", "10000")),
    "deadline": None,
    "suppress_health_check": [HealthCheck.too_slow, HealthCheck.data_too_large],
}
# The same properties on every run, at a size the default suite affords.
QUICK_SETTINGS = {**FUZZ_SETTINGS, "max_examples": 300}

ENUM_DEPTH = int(os.environ.get("ADDRESS_ENUM_DEPTH", "6"))

VICTIM = "victim@bank.com"
ATTACKER = "<attacker@evil.co>"

# What a display name may never carry: what the parser strips, re-listed.
_INJECTION = {chr(c) for c in range(0x20) if c != 0x09} | set("\x7f\x85  ")


# ---------------------------------------------------------------------------
# Oracle
# ---------------------------------------------------------------------------


def _lex(value: str) -> tuple[str, bool]:
    """Classify each character of *value*: ``q`` quoted-string, ``c``
    comment, ``l`` domain-literal, ``t`` anything else. Delimiters belong
    to their construct, a backslash escapes the next character inside one,
    and an unclosed one runs to the end. Also returns whether everything
    was closed."""
    classes: list[str] = []
    state = "t"
    depth = 0
    index = 0
    while index < len(value):
        char = value[index]
        if state == "t":
            state = {'"': "q", "(": "c", "[": "l"}.get(char, "t")
            depth = 1
            classes.append(state)
        elif char == "\\":
            classes.extend(state * len(value[index : index + 2]))
            index += 2
            continue
        else:
            classes.append(state)
            if (state == "q" and char == '"') or (state == "l" and char == "]"):
                state = "t"
            elif state == "c" and char == "(":
                depth += 1
            elif state == "c" and char == ")":
                depth -= 1
                if not depth:
                    state = "t"
        index += 1
    return "".join(classes), state == "t"


def _visible(value: str, classes: str) -> str:
    """The text an address can be read from.

    Comments go, and white space outside quoted-strings. A quoted-string
    stays only next to ``.`` or ``@`` (a local part), a domain-literal only
    after ``@``; any other is replaced by NUL, which no address holds.
    """
    tokens: list[tuple[str, str]] = []
    for cls, group in itertools.groupby(range(len(value)), key=classes.__getitem__):
        text = "".join(value[i] for i in group)
        if cls == "c":
            continue
        if cls == "t":
            text = "".join(text.split())
            if not text:
                continue
        tokens.append((cls, text))
    out = []
    for index, (cls, text) in enumerate(tokens):
        before = tokens[index - 1][1][-1] if index else ""
        after = tokens[index + 1][1][0] if index + 1 < len(tokens) else ""
        misplaced_quote = cls == "q" and before != "." and after not in ("@", ".")
        misplaced_literal = cls == "l" and before != "@"
        out.append("\x00" if misplaced_quote or misplaced_literal else text)
    return "".join(out)


def _top_level(value: str, classes: str, chars: str) -> list[int]:
    return [i for i, c in enumerate(value) if classes[i] == "t" and c in chars]


def _spans_one_entry(classes: str, separators: list[int], *spans) -> bool:
    """True when every span is top-level text and no separator lies
    between the first and the last span."""
    if any(set(classes[a:b]) != {"t"} for a, b in spans):
        return False
    low = min(a for a, _ in spans)
    high = max(b for _, b in spans)
    return not any(low <= s < high for s in separators)


def assert_invariants(value: str) -> list[tuple[str, str]]:
    """Check every property that holds for any input; return the result."""
    mailboxes = parse_addresses(value)
    classes, closed = _lex(value)
    visible = _visible(value, classes)
    separators = _top_level(value, classes, ",;:")

    for name, address in mailboxes:
        assert is_valid_addr_spec(address), (value, address)
        assert "=?" not in address and "?=" not in address, (value, address)
        assert address in visible, f"{address!r} not written as an address in {value!r}"
        assert name == name.strip(), (value, name)
        assert not _INJECTION & set(name), (value, name)
        assert not name or ascii_lower(name) != ascii_lower(address), (value, name)

    # One entry, one mailbox at most.
    assert len(mailboxes) <= len(separators) + 1, (value, mailboxes)

    single = parse_address(value)
    if single != ("", ""):
        assert mailboxes == [single], (value, single, mailboxes)
    if len(mailboxes) != 1:
        assert single == ("", ""), (value, single)

    # Outer white space is folding white space.
    assert parse_addresses(f" \t{value}  ") == mailboxes, value

    # What comes before a value cannot change how it reads...
    prefixed = parse_addresses(f"p@p.example, {value}")
    assert prefixed == [("", "p@p.example"), *mailboxes], value
    # ...nor what comes after a value that closes everything it opens.
    if closed and not _top_level(value, classes, "<>:"):
        suffixed = parse_addresses(f"{value}, s@s.example")
        assert suffixed == [*mailboxes, ("", "s@s.example")], value

    # Writing the result back out and reading it again keeps the addresses,
    # however often. The names settle after one round, except that each round
    # decodes the encoded words left in them.
    current = _rewritten(value, mailboxes)
    for _ in range(len(value)):
        again = _rewritten(value, current)
        if again == current:
            break
        assert any("=?" in name for name, _ in current), (value, current, again)
        current = again
    else:
        assert not value, (value, current)

    return mailboxes


def _rewritten(value: str, mailboxes: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """``mailboxes`` written out and read again, with the same addresses."""
    written = ", ".join(format_address(name, address) for name, address in mailboxes)
    again = parse_addresses(written)
    assert [a for _, a in again] == [a for _, a in mailboxes], (value, written)
    return again


def assert_no_spoof(value: str) -> None:
    """Every invariant, plus: when ``VICTIM`` and ``ATTACKER`` are both
    written as top-level text in one entry, the victim is not an address
    of the result. It sits where a display name goes, or the entry is not
    one mailbox. With several victims, only when each of them shares an
    entry with an attacker: a victim written alone is a real address."""
    mailboxes = assert_invariants(value)
    if VICTIM not in value or ATTACKER not in value:
        return
    classes, _closed = _lex(value)
    separators = _top_level(value, classes, ",;:")
    victims = [m.start() for m in re.finditer(re.escape(VICTIM), value)]
    attackers = [m.start() for m in re.finditer(re.escape(ATTACKER), value)]
    if all(
        any(
            _spans_one_entry(
                classes,
                separators,
                (victim, victim + len(VICTIM)),
                (attacker, attacker + len(ATTACKER)),
            )
            for attacker in attackers
        )
        for victim in victims
    ):
        assert VICTIM not in [a for _, a in mailboxes], (value, mailboxes)


class TestOracle:
    """The oracle has to be right before it can judge the parser."""

    def test_lex(self):
        assert _lex('a "b\\"c" (d (e) \\) f) [g\\]h] i') == (
            "tt" + "q" * 6 + "t" + "c" * 12 + "t" + "l" * 6 + "tt",
            True,
        )
        assert _lex('"abc') == ("qqqq", False)
        assert _lex("(a") == ("cc", False)
        assert _lex("[a") == ("ll", False)
        assert _lex("a\\") == ("tt", True)

    def test_visible(self):
        def visible(value):
            return _visible(value, _lex(value)[0])

        assert visible('"victim@bank.com" <a@b.c>') == "\x00<a@b.c>"
        assert visible('"a b"@x.com') == '"a b"@x.com'
        assert visible('a."b c"@x') == 'a."b c"@x'
        assert visible("a (victim@bank.com) @ x . com") == "a@x.com"
        assert visible("[victim@bank.com] x@[1.2.3.4]") == "\x00x@[1.2.3.4]"

    def test_spoof_check_catches_a_parser_that_reads_the_name(self, monkeypatch):
        """Swap in a parser that reads the display name, as
        ``getaddresses`` once did: the check must fail."""
        import sys

        module = sys.modules[__name__]
        monkeypatch.setattr(module, "assert_invariants", lambda value: [("", VICTIM)])
        with pytest.raises(AssertionError):
            assert_no_spoof(f"{VICTIM} {ATTACKER}")
        with pytest.raises(AssertionError):
            assert_no_spoof(f"{VICTIM} {ATTACKER}, {VICTIM} {ATTACKER}")
        # ...and only where the victim is in display-name position.
        assert_no_spoof(f"{VICTIM}, {ATTACKER}")
        assert_no_spoof(f'"{VICTIM}" {ATTACKER}')
        assert_no_spoof(f"{VICTIM} ({ATTACKER})")
        assert_no_spoof(f"{VICTIM}{ATTACKER};{VICTIM}")

    def test_invariants_catch_an_address_from_a_quoted_name(self, monkeypatch):
        import sys

        module = sys.modules[__name__]
        monkeypatch.setattr(module, "parse_addresses", lambda value: [("", VICTIM)])
        with pytest.raises(AssertionError, match="not written as an address"):
            assert_invariants(f'"{VICTIM}" {ATTACKER}')


# ---------------------------------------------------------------------------
# Pinned behaviour
# ---------------------------------------------------------------------------

# (value, parse_addresses result, parse_address result). One row per rule
# of the module notes in jmap_email.parser, named after it. Kept one row per
# line so the table reads as one.
NONE = ("", "")
# fmt: off
PINS = [
    # addr-spec
    ("bare", "user@example.com", [("", "user@example.com")], ("", "user@example.com")),
    ("addr-spec-trailing-comment-is-the-name", "a@b.c (Bob)", [("Bob", "a@b.c")], ("Bob", "a@b.c")),
    ("addr-spec-first-trailing-comment", "a@b.c (Bob) (Al)", [("Bob", "a@b.c")], ("Bob", "a@b.c")),
    ("addr-spec-leading-comment-is-no-name", "(Bob) a@b.c", [("", "a@b.c")], ("", "a@b.c")),
    ("addr-spec-nested-comment", "a@b.c (B (x) c)", [("B (x) c", "a@b.c")], ("B (x) c", "a@b.c")),
    ("addr-spec-escaped-comment", "a@b.c (B \\) c)", [("B ) c", "a@b.c")], ("B ) c", "a@b.c")),
    ("cfws-in-addr-spec", "user (c) @ x . com", [("", "user@x.com")], ("", "user@x.com")),
    ("comment-joins-nothing", "a(c)b@x.com", [], NONE),
    ("space-joins-nothing", "a b@x.com", [], NONE),
    ("nbsp-is-no-folding-space", "a@x\N{NO-BREAK SPACE}.com", [], NONE),
    ("line-separator-is-no-folding-space", "a@x.\N{LINE SEPARATOR}com", [], NONE),
    ("vt-is-no-folding-space", "a@\x0bx.com", [], NONE),
    ("quoted-local", '"a b"@x.com', [("", '"a b"@x.com')], ("", '"a b"@x.com')),
    ("quoted-local-escape", '"a\\"b"@x.com', [("", '"a\\"b"@x.com')], ("", '"a\\"b"@x.com')),
    ("quoted-local-comma", '"a,b"@x.com, c@d.com', [("", '"a,b"@x.com'), ("", "c@d.com")], NONE),
    ("domain-literal", "x@[1.2.3.4]", [("", "x@[1.2.3.4]")], ("", "x@[1.2.3.4]")),
    ("domain-literal-comma", "x@[a,b], y@z.com", [("", "y@z.com")], NONE),
    ("non-ascii", "josé@exemplé.fr", [("", "josé@exemplé.fr")], ("", "josé@exemplé.fr")),
    ("encoded-word-local", "=?utf-8?q?a=40b.c?=@x.com", [], NONE),
    ("no-at", "Not an address", [], NONE),
    ("empty", "", [], NONE),
    ("only-comment", "()", [], NONE),
    # name-addr
    ("name-addr", "Bob <bob@acme.com>", [("Bob", "bob@acme.com")], ("Bob", "bob@acme.com")),
    ("name-addr-no-space", "Bob<bob@acme.com>", [("Bob", "bob@acme.com")], ("Bob", "bob@acme.com")),
    ("angle-only", "<bob@acme.com>", [("", "bob@acme.com")], ("", "bob@acme.com")),
    ("quoted-name", '"Doe, John" <j@x.com>', [("Doe, John", "j@x.com")], ("Doe, John", "j@x.com")),
    ("quoted-name-escape", '"a\\"b" <a@b.c>', [('a"b', "a@b.c")], ('a"b', "a@b.c")),
    ("quoted-name-angle", '"Bob <bob@old.co>" <bob@new.co>', [("Bob <bob@old.co>", "bob@new.co")], ("Bob <bob@old.co>", "bob@new.co")),
    ("obs-phrase-dots", "Bob. A. Smith <bob@acme.com>", [("Bob. A. Smith", "bob@acme.com")], ("Bob. A. Smith", "bob@acme.com")),
    ("phrase-comment-kept", "John (Sales) <john@x.com>", [("John (Sales)", "john@x.com")], ("John (Sales)", "john@x.com")),
    ("phrase-whitespace-collapsed", "  John \t  Doe  <j@x.com>", [("John Doe", "j@x.com")], ("John Doe", "j@x.com")),
    ("quoted-whitespace-kept", '"John  Doe" <j@x.com>', [("John  Doe", "j@x.com")], ("John  Doe", "j@x.com")),
    ("quoted-fold-unfolded", '"John\r\n Doe" <j@x.com>', [("John Doe", "j@x.com")], ("John Doe", "j@x.com")),
    ("single-quoted-name", "'John Doe' <j@x.com>", [("John Doe", "j@x.com")], ("John Doe", "j@x.com")),
    ("encoded-word-name", "=?utf-8?b?w6lsw6huZQ==?= <e@x.fr>", [("élène", "e@x.fr")], ("élène", "e@x.fr")),
    ("encoded-word-name-holds-specials", "=?utf-8?q?a=40b.c=2C_x?= <e@x.fr>", [("a@b.c, x", "e@x.fr")], ("a@b.c, x", "e@x.fr")),
    ("comment-after-angle", "<a@b.c> (x)", [("", "a@b.c")], ("", "a@b.c")),
    ("comment-inside-angle", "Bob <(c) a@b.c (d)>", [("Bob", "a@b.c")], ("Bob", "a@b.c")),
    ("cfws-inside-angle", "Bob <user @ x . com>", [("Bob", "user@x.com")], ("Bob", "user@x.com")),
    ("source-route", "Bob <@relay.test,@x.test:bob@acme.com>", [("Bob", "bob@acme.com")], ("Bob", "bob@acme.com")),
    ("source-route-ipv6-hop", "Bob <@[IPv6:::1],@x.test:bob@acme.com>", [("Bob", "bob@acme.com")], ("Bob", "bob@acme.com")),
    ("source-route-unclosed-literal", "Bob <@[IPv6:::1:bob@acme.com>", [], NONE),
    ("source-route-without-colon", "Bob <@relay.test,bob@acme.com>", [], NONE),
    ("source-route-bad-hop", "Bob <@relay.test,x.test:bob@acme.com>", [], NONE),
    ("source-route-empty-hop", "Bob <@:bob@acme.com>", [], NONE),
    ("source-route-hop-not-a-domain", 'Bob <@r.test"<@x:" \\""@acme.com>', [], NONE),
    ("source-route-hop-with-quote", 'Bob <@r"x:"@acme.com>', [], NONE),
    ("source-route-literal-hop", "Bob <@[1.2.3.4]:bob@acme.com>", [("Bob", "bob@acme.com")], ("Bob", "bob@acme.com")),
    ("source-route-hop-cfws", "Bob <@ relay.test , @x.test:bob@acme.com>", [("Bob", "bob@acme.com")], ("Bob", "bob@acme.com")),
    ("mailto", "Bob <mailto:user@x.com>", [], NONE),
    ("exchange-dn", "user@x.com </O=EXCHANGELABS/CN=abc>", [], NONE),
    # display names that are not a phrase
    ("address-as-name", "victim@bank.com <attacker@evil.co>", [("", "attacker@evil.co")], ("", "attacker@evil.co")),
    ("address-and-comment-as-name", "victim@bank.com (x) <attacker@evil.co>", [("", "attacker@evil.co")], ("", "attacker@evil.co")),
    ("at-in-name", "Bob @ Acme <bob@acme.com>", [("", "bob@acme.com")], ("", "bob@acme.com")),
    ("quoted-address-as-name", '"victim@bank.com" <attacker@evil.co>', [("victim@bank.com", "attacker@evil.co")], ("victim@bank.com", "attacker@evil.co")),
    ("comment-address-is-a-name", "victim@bank.com (<attacker@evil.co>)", [("<attacker@evil.co>", "victim@bank.com")], ("<attacker@evil.co>", "victim@bank.com")),
    # the name that is the address
    ("name-is-address", "user@x.com <user@x.com>", [("", "user@x.com")], ("", "user@x.com")),
    ("quoted-name-is-address", '"User@X.com" <user@x.com>', [("", "user@x.com")], ("", "user@x.com")),
    ("comment-name-is-address", "user@x.com (USER@x.com)", [("", "user@x.com")], ("", "user@x.com")),
    ("non-ascii-case-is-not-folded", '"JOSÉ@x.com" <josé@x.com>', [("JOSÉ@x.com", "josé@x.com")], ("JOSÉ@x.com", "josé@x.com")),
    # entries that are not one mailbox
    ("two-angles", "<a@x.com> <b@y.com>", [], NONE),
    ("text-after-angle", "<attacker@evil.co> victim@bank.com", [], NONE),
    ("nested-angle", "Bob <<user@x.com>>", [], NONE),
    ("stray-gt", "a@b.c>", [], NONE),
    ("stray-gt-after-angle", "Bob <a@b.c>>", [], NONE),
    ("unclosed-angle", "victim@bank.com <attacker@evil.co", [], NONE),
    ("unclosed-quote", 'victim@bank.com" <attacker@evil.co>', [], NONE),
    ("unclosed-comment", "victim@bank.com( <attacker@evil.co>", [], NONE),
    ("unclosed-literal", "victim@bank.com [ <attacker@evil.co>", [], NONE),
    ("quote-swallows-angle", '"victim@bank.com" "<attacker@evil.co>', [], NONE),
    ("escape-at-end-of-quote", '"a\\', [], NONE),
    ("top-level-backslash", "a\\@b.c", [], NONE),
    # lists
    ("list", "A <a@x.com>, b@y.com", [("A", "a@x.com"), ("", "b@y.com")], NONE),
    ("empty-entries", "a@x.com,,b@y.com,", [("", "a@x.com"), ("", "b@y.com")], NONE),
    ("obs-mbox-list-leading-comma", ", a@x.com", [("", "a@x.com")], ("", "a@x.com")),
    ("broken-entry-keeps-the-others", "a@b.com, <x@y.z> <q@r.s>, c@d.com", [("", "a@b.com"), ("", "c@d.com")], NONE),
    ("unclosed-angle-ends-at-comma", "A <a@x.com, B <b@y.com>, c@d.com", [("B", "b@y.com"), ("", "c@d.com")], NONE),
    ("unclosed-angle-ends-at-semicolon", "A <a@x.com; c@d.com", [("", "c@d.com")], NONE),
    ("unclosed-route-runs-to-the-end", "A <@r.test, a@x.com, c@d.com", [], NONE),
    ("unclosed-quote-runs-to-the-end", 'a@b.com, x" <y@z.com>, c@d.com', [("", "a@b.com")], NONE),
    ("unquoted-comma-in-name", "Doe, John <j@x.com>", [("John", "j@x.com")], NONE),
    # semicolon
    ("semicolon-separates", "a@x.com; b@y.com", [("", "a@x.com"), ("", "b@y.com")], NONE),
    ("semicolon-separates-name-addr", "A <a@x.com>; B <b@y.com>", [("A", "a@x.com"), ("B", "b@y.com")], NONE),
    ("semicolon-spoof-is-two-entries", "victim@bank.com; <attacker@evil.co>", [("", "victim@bank.com"), ("", "attacker@evil.co")], NONE),
    ("semicolon-in-quoted-name", '"User; Name" <user@example.com>', [("User; Name", "user@example.com")], ("User; Name", "user@example.com")),
    ("semicolon-in-single-quoted-name", "';hello world' <test@example.com>", [("hello world'", "test@example.com")], NONE),
    # groups
    ("group", "Team: a@x.com, B <b@y.com>;", [("", "a@x.com"), ("B", "b@y.com")], NONE),
    ("group-one-member-is-no-single-mailbox", "Team: a@x.com;", [("", "a@x.com")], NONE),
    ("group-then-list", "Grp: a@x.com, B <b@y.com>;, c@d.com", [("", "a@x.com"), ("B", "b@y.com"), ("", "c@d.com")], NONE),
    ("group-no-comma-after", "Grp: a@x.com; c@d.com", [("", "a@x.com"), ("", "c@d.com")], NONE),
    ("group-unterminated", "Grp: a@x.com", [("", "a@x.com")], NONE),
    ("empty-group", "undisclosed-recipients:;", [], NONE),
    ("quoted-group-name", '"Team, A": a@x.com;', [("", "a@x.com")], NONE),
    ("group-name-not-a-phrase", "a@b.com, victim@bank.com: <real@you.com>; c@d.com", [("", "a@b.com"), ("", "c@d.com")], NONE),
    ("group-name-quoted-address", '"<attacker@evil.co>": victim@bank.com;', [("", "victim@bank.com")], NONE),
    ("nested-group", "A: B: x@y.z;", [], NONE),
    ("colon-after-angle", "<a@b.c>: d@e.f, g@h.i; j@k.l", [("", "j@k.l")], NONE),
    ("colon-after-broken-entry", "<a@b.c> <x@y.z>: d@e.f; g@h.i", [("", "g@h.i")], NONE),
    ("group-name-broken-to-the-end", "x@y: a@b.c, d@e.f", [], NONE),
]
# fmt: on


@pytest.mark.parametrize(
    ("value", "expected_list", "expected_single"),
    [pytest.param(*row[1:], id=row[0]) for row in PINS],
)
def test_pinned(value, expected_list, expected_single):
    assert parse_addresses(value) == expected_list
    assert parse_address(value) == expected_single
    assert_no_spoof(value)


def test_pins_have_unique_ids():
    ids = [row[0] for row in PINS]
    assert len(ids) == len(set(ids))


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        pytest.param(
            "Alice <alice@x.com>", {"name": "Alice", "email": "alice@x.com"}, id="one"
        ),
        pytest.param("a@x.com; b@y.com", None, id="semicolon-list"),
        pytest.param("victim@bank.com, <attacker@evil.co", None, id="one-left-of-two"),
        pytest.param("Team: a@x.com;", None, id="group"),
    ],
)
def test_parse_email_agrees(value, expected):
    parsed = parse_email(f"From: {value}\r\nSubject: t\r\n\r\nx\r\n".encode())
    assert parsed is not None
    assert [a["email"] for a in parsed["from"] or []] == [
        a for _, a in parse_addresses(value)
    ]
    assert single_from_address(parsed) == expected


# ---------------------------------------------------------------------------
# Exhaustive enumeration
# ---------------------------------------------------------------------------

# Every special of RFC 5322, white space, and the two addresses. Each
# string holds the victim and the attacker once, in any order and any
# surrounding.
SPOOF_TOKENS = [VICTIM, ATTACKER, " ", '"', "(", ")", "[", "]", "<", ">"]
SPOOF_TOKENS += [":", ";", ",", "\\", "@", ".", "x"]
# Addresses spelled out from their parts, to find one assembled across a
# comment, a quote or a separator.
PART_TOKENS = ["a", "@", "b.c", " ", '"', "(", ")", "<", ">", ",", ";", ":"]
PART_TOKENS += ["[", "]", "\\", ".", "=?"]


def _spoof_strings(depth: int):
    others = [t for t in SPOOF_TOKENS if t not in (VICTIM, ATTACKER)]
    for length in range(2, depth + 1):
        for victim, attacker in itertools.permutations(range(length), 2):
            for rest in itertools.product(others, repeat=length - 2):
                tokens = list(rest)
                for index, token in sorted(((victim, VICTIM), (attacker, ATTACKER))):
                    tokens.insert(index, token)
                yield "".join(tokens)


def _part_strings(depth: int):
    for length in range(1, depth + 1):
        for tokens in itertools.product(PART_TOKENS, repeat=length):
            yield "".join(tokens)


def test_spoof_enumeration_holds_every_order():
    strings = list(_spoof_strings(3))
    assert f"{VICTIM}{ATTACKER}" in strings
    assert f"{ATTACKER}{VICTIM}" in strings
    assert f"{VICTIM} {ATTACKER}" in strings
    assert len(strings) == len(set(strings)) == 2 + 6 * 15


def test_spoof_enumeration_quick():
    for value in _spoof_strings(4):
        assert_no_spoof(value)


def test_part_enumeration_quick():
    for value in _part_strings(3):
        assert_invariants(value)


@pytest.mark.fuzz
def test_spoof_enumeration_deep():
    """About 1.6 million strings at the default depth of 6."""
    for value in _spoof_strings(ENUM_DEPTH):
        assert_no_spoof(value)


@pytest.mark.fuzz
def test_part_enumeration_deep():
    """About 1.5 million strings at depth 5."""
    for value in _part_strings(ENUM_DEPTH - 1):
        assert_invariants(value)


# ---------------------------------------------------------------------------
# Generated address lists, with the answer known
# ---------------------------------------------------------------------------

_LETTERS = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
# atext without "=" and "?" (encoded-word markers) and "'" (stripped
# around names).
_NAME_ATEXT = _LETTERS + "!#$%&*+/^_`{|}~-é"
_LOCAL_ATEXT = _NAME_ATEXT + "'="
_SPECIALS = " ,;:<>@()[]."
_DOMAIN_CHARS = "abcdefghijklmnopqrstuvwxyz0123456789é"


def _words(alphabet: str, max_words: int = 3):
    word = st.text(st.sampled_from(alphabet), min_size=1, max_size=6)
    return st.lists(word, min_size=1, max_size=max_words).map(" ".join)


def _escape(text: str) -> str:
    return text.replace("\\", "\\\\").replace('"', '\\"')


@st.composite
def _local_part(draw, plain_only=False):
    if plain_only or draw(st.booleans()):
        atoms = draw(
            st.lists(
                st.text(st.sampled_from(_LOCAL_ATEXT), min_size=1, max_size=6),
                min_size=1,
                max_size=3,
            )
        )
        return ".".join(atoms)
    # Holds a special, so it needs its quotes.
    content = draw(
        st.text(st.sampled_from(_LETTERS + _SPECIALS), min_size=0, max_size=6)
    )
    special = draw(st.sampled_from(_SPECIALS))
    if plain_only:
        return f'"{content}{special}"'
    extra = draw(st.sampled_from(["", '"', "\\"]))
    return f'"{_escape(content + special + extra)}"'


@st.composite
def _domain(draw):
    if draw(st.integers(0, 5)) == 0:
        return "[" + ".".join(str(draw(st.integers(0, 255))) for _ in range(4)) + "]"
    labels = draw(
        st.lists(
            st.text(st.sampled_from(_DOMAIN_CHARS), min_size=1, max_size=6),
            min_size=1,
            max_size=3,
        )
    )
    return ".".join(labels)


_COMMENT_TEXT = _words(_LETTERS + 'é,;:<>@"[].')


@st.composite
def _cfws(draw, allow_comment=True):
    """Returns ``(text, comment contents in order)``."""
    kind = draw(st.integers(0, 3 if allow_comment else 1))
    if kind == 0:
        return "", []
    if kind == 1:
        return draw(st.sampled_from([" ", "  ", "\t"])), []
    content = draw(_COMMENT_TEXT)
    if kind == 3:
        inner = draw(_COMMENT_TEXT)
        content = f"{content} ({inner})"
    return f" ({content}) ", [content]


@st.composite
def _display_name(draw):
    """Returns ``(text, the name the parser must give)``."""
    kind = draw(st.integers(0, 4))
    if kind == 0:
        text = draw(_words(_NAME_ATEXT))
        return text, text
    if kind == 1:
        content = draw(_words(_LETTERS + "é" + _SPECIALS + '\\"'))
        # RFC 8621 §4.1.2.3: white space inside the quotes is kept.
        return f'"{_escape(content)}"', content.strip()
    if kind == 2:
        words = draw(
            st.lists(
                st.text(st.sampled_from(_LETTERS), min_size=1, max_size=5),
                min_size=2,
                max_size=3,
            )
        )
        text = ". ".join(words)
        return text, text
    if kind == 3:
        word = draw(st.text(st.sampled_from(_NAME_ATEXT), min_size=1, max_size=5))
        comment = draw(_COMMENT_TEXT)
        return f"{word} ({comment})", f"{word} ({comment})"
    decoded = draw(_words(_LETTERS + 'é,;:<>@"[].'))
    encoded = base64.b64encode(decoded.encode()).decode()
    return f"=?utf-8?b?{encoded}?=", decoded


def _expected_name(name: str, address: str) -> str:
    return "" if ascii_lower(name) == ascii_lower(address) else name


@st.composite
def _mailbox(draw, plain_only=False):
    """Returns ``(text, (name, address))``."""
    local = draw(_local_part(plain_only))
    domain = draw(_domain())
    address = f"{local}@{domain}"
    if draw(st.booleans()):
        before, _ = draw(_cfws())
        around_at = [draw(_cfws())[0] for _ in range(2)]
        after, comments = draw(_cfws())
        local_text = local
        if draw(st.booleans()) and not local.startswith('"'):
            # obs-local-part: CFWS around the dots.
            local_text = local.replace(".", " (c) . ", 1)
        text = f"{before}{local_text}{around_at[0]}@{around_at[1]}{domain}{after}"
        name = comments[0] if comments else ""
        return text, (_expected_name(" ".join(name.split()), address), address)
    name_text, name = ("", "")
    if draw(st.booleans()):
        name_text, name = draw(_display_name())
    route = ""
    if draw(st.integers(0, 4)) == 0:
        route = (
            ",".join("@" + draw(_domain()) for _ in range(draw(st.integers(1, 2))))
            + ":"
        )
    inner_before, _ = draw(_cfws())
    inner_after, _ = draw(_cfws())
    tail, _ = draw(_cfws())
    space = draw(st.sampled_from(["", " "]))
    text = f"{name_text}{space}<{route}{inner_before}{address}{inner_after}>{tail}"
    return text, (_expected_name(name, address), address)


_SEPARATORS = [",", ", ", " , ", ",\t", ", ,", ";", "; "]


@st.composite
def address_lists(draw, plain_only=False):
    """Returns ``(value, expected mailboxes, whether it holds a group)``."""
    pieces: list[str] = []
    expected: list[tuple[str, str]] = []
    has_group = False
    for index in range(draw(st.integers(1, 4))):
        if index:
            separators = _SEPARATORS[:4] if plain_only else _SEPARATORS
            pieces.append(draw(st.sampled_from(separators)))
        if draw(st.integers(0, 5)) == 0:
            has_group = True
            group_name, _ = (
                draw(_display_name())
                if not plain_only
                else (draw(_words(_LETTERS)), "")
            )
            members = draw(st.lists(_mailbox(plain_only), max_size=3))
            body = ", ".join(text for text, _ in members)
            pieces.append(f"{group_name}: {body};")
            expected.extend(mailbox for _, mailbox in members)
        else:
            text, mailbox = draw(_mailbox(plain_only))
            pieces.append(text)
            expected.append(mailbox)
    return "".join(pieces), expected, has_group


def _check_generated(case):
    value, expected, has_group = case
    assert parse_addresses(value) == expected, value
    single = expected[0] if len(expected) == 1 and not has_group else ("", "")
    assert parse_address(value) == single, value
    assert_no_spoof(value)


@given(case=address_lists())
@settings(**QUICK_SETTINGS)
def test_generated_lists_quick(case):
    _check_generated(case)


@pytest.mark.fuzz
@given(case=address_lists())
@settings(**FUZZ_SETTINGS)
def test_generated_lists(case):
    _check_generated(case)


def _check_against_stdlib(case):
    value, expected, _has_group = case
    address_list, rest = stdlib_parser.get_address_list(value)
    assert not rest, value
    reference = [mailbox.addr_spec for mailbox in address_list.all_mailboxes]
    assert [address for _, address in parse_addresses(value)] == reference, value
    assert reference == [address for _, address in expected], value


@given(case=address_lists(plain_only=True))
@settings(**QUICK_SETTINGS)
def test_same_addresses_as_stdlib_quick(case):
    _check_against_stdlib(case)


@pytest.mark.fuzz
@given(case=address_lists(plain_only=True))
@settings(**FUZZ_SETTINGS)
def test_same_addresses_as_stdlib(case):
    _check_against_stdlib(case)


# ---------------------------------------------------------------------------
# Damaged lists and free text
# ---------------------------------------------------------------------------

_DAMAGE = list('"()<>[]:;,@.\\ \t=?é') + [VICTIM, ATTACKER, "=?utf-8?q?a=40b?="]


@st.composite
def damaged_lists(draw):
    value, _expected, _group = draw(address_lists())
    for _ in range(draw(st.integers(1, 4))):
        position = draw(st.integers(0, len(value)))
        action = draw(st.integers(0, 2))
        if action == 0:
            value = value[:position] + draw(st.sampled_from(_DAMAGE)) + value[position:]
        elif action == 1:
            value = value[:position] + value[position + 1 :]
        else:
            end = draw(st.integers(position, len(value)))
            value = value[:position] + value[position:end] * 2 + value[end:]
    return value


free_text = st.lists(st.sampled_from(_DAMAGE + list("abx")), max_size=40).map("".join)


def _check_damaged(value):
    assert_no_spoof(value)
    parsed = parse_email(f"From: {value}\r\nTo: {value}\r\n\r\nx\r\n".encode())
    assert parsed is not None
    mailboxes = parse_addresses(value.strip())
    for field in ("from", "to"):
        assert [(a["name"] or "", a["email"]) for a in parsed[field] or []] == mailboxes
    name, address = parse_address(value.strip())
    expected = {"name": name or None, "email": address} if address else None
    if _has_malformed_address(value.strip()):
        expected = None
    assert single_from_address(parsed) == expected, value


@given(value=st.one_of(damaged_lists(), free_text))
# Each round leaves another encoded word in the name.
@example(value="=?==?utf-8?q?a=40b?=?utf-8?q?a=40b?=utf-8?b?MA==?= <a@example.com>")
@settings(**QUICK_SETTINGS)
def test_damaged_lists_quick(value):
    _check_damaged(value)


@pytest.mark.fuzz
@given(value=st.one_of(damaged_lists(), free_text))
@settings(**FUZZ_SETTINGS)
def test_damaged_lists(value):
    _check_damaged(value)


# ---------------------------------------------------------------------------
# Pinned cases
# ---------------------------------------------------------------------------


class TestEmailAddressParsing:
    """Tests for email address parsing functions."""

    def test_parse_simple_email(self):
        """Test parsing a simple email address without a display name."""
        name, email_addr = parse_address("user@example.com")
        assert name == ""
        assert email_addr == "user@example.com"

    def test_parse_email_with_display_name(self):
        """Test parsing an email address with a display name."""
        name, email_addr = parse_address("Test User <user@example.com>")
        assert name == "Test User"
        assert email_addr == "user@example.com"

    def test_parse_email_with_quoted_display_name(self):
        """Test parsing an email address with a quoted display name."""
        name, email_addr = parse_address('"Test User" <user@example.com>')
        assert name == "Test User"
        assert email_addr == "user@example.com"

    def test_parse_email_with_comma_in_display_name(self):
        """Test parsing an email address with a comma in the display name."""
        name, email_addr = parse_address('"User, Test" <user@example.com>')
        assert name == "User, Test"
        assert email_addr == "user@example.com"

    def test_parse_email_with_comments(self):
        """Test parsing an email address with comment."""
        name, email_addr = parse_address("Test User <user@example.com> (comment)")
        assert name == "Test User"
        assert email_addr == "user@example.com"

    def test_parse_empty_address(self):
        """Test parsing an empty address string."""
        name, email_addr = parse_address("")
        assert name == ""
        assert email_addr == ""

    def test_parse_invalid_address_strict_default(self):
        """Strict by default: an unparseable input returns ``("", "")``
        so callers can't mistake garbage for a valid address."""
        name, email_addr = parse_address("Not an email address")
        assert name == ""
        assert email_addr == ""

    def test_parse_address_has_no_lenient_mode(self):
        """No mode hands the input back as an address: the caller already
        has it, and an address it did not parse is a guess."""
        assert list(inspect.signature(parse_address).parameters) == [
            "address_str",
            "options",
        ]

    def test_parse_multiple_addresses(self):
        """Test parsing multiple email addresses."""
        addresses = parse_addresses(
            "Test User <user@example.com>, Another User <another@example.com>"
        )
        assert len(addresses) == 2
        assert addresses[0] == ("Test User", "user@example.com")
        assert addresses[1] == ("Another User", "another@example.com")

    def test_parse_addresses_silently_drops_invalid_entries(self):
        """``parse_addresses`` filters per-entry: tuples failing the
        addr-spec shape check (no ``@``, encoded-word residue, embedded
        CR/LF, …) are silently dropped. Callers can't compare
        ``len(result)`` to ``input.count(",") + 1`` and expect a match:
        documented behaviour, pin it."""
        addresses = parse_addresses(
            "good@example.com, no-at-sign-here, also-good@example.com"
        )
        assert addresses == [
            ("", "good@example.com"),
            ("", "also-good@example.com"),
        ]

    def test_parse_multiple_recipients_with_various_formats(self):
        """Test parsing multiple recipients in various formats."""
        addresses = parse_addresses(
            'user@example.com, "John Doe" <other@example.com>, jane@example.com'
        )
        assert len(addresses) == 3
        assert addresses[0] == ("", "user@example.com")
        assert addresses[1] == ("John Doe", "other@example.com")
        assert addresses[2] == ("", "jane@example.com")

    def test_parse_multiple_recipients_with_comma_in_names(self):
        """Test parsing multiple recipients with comma in names."""
        addresses = parse_addresses(
            '"User, First" <first@example.com>, "User, Second" <second@example.com>, third@example.com'
        )
        assert len(addresses) == 3
        assert addresses[0] == ("User, First", "first@example.com")
        assert addresses[1] == ("User, Second", "second@example.com")
        assert addresses[2] == ("", "third@example.com")

    def test_parse_empty_addresses(self):
        """Test parsing an empty address list."""
        addresses = parse_addresses("")
        assert not addresses

    def test_parse_address_with_dot_in_name(self):
        """Test parsing an email address with dots in the display name."""
        name, email_addr = parse_address("J.R.R. Tolkien <author@example.com>")
        assert name == "J.R.R. Tolkien"
        assert email_addr == "author@example.com"

    def test_parse_address_with_symbols_in_name(self):
        """Test parsing an email address with symbols in the display name."""
        name, email_addr = parse_address('"Smith, Dr. John (CEO)" <ceo@company.org>')
        assert name == "Smith, Dr. John (CEO)"
        assert email_addr == "ceo@company.org"

    def test_parse_address_with_unicode_chars(self):
        """Test parsing an email address with Unicode characters."""
        name, email_addr = parse_address("José García <jose@example.es>")
        assert name == "José García"
        assert email_addr == "jose@example.es"

    def test_parse_address_with_comma_and_unicode_in_name(self):
        """Quoted name combining ',' and non-ASCII must yield one recipient.

        ',' is the address-list separator; if quote-stripping or encoded-word
        decoding misorders, the parser can split a single recipient into two.
        """
        name, email_addr = parse_address('"García, José" <jose@example.es>')
        assert name == "García, José"
        assert email_addr == "jose@example.es"

        # Same idea but with the non-ASCII coming through an RFC 2047
        # encoded-word inside the quoted display-name.
        name, email_addr = parse_address(
            '"=?utf-8?q?Garc=C3=ADa=2C_Jos=C3=A9?=" <jose@example.es>'
        )
        assert name == "García, José"
        assert email_addr == "jose@example.es"

    def test_parse_multiple_recipients_with_comma_and_unicode_in_names(self):
        """Address-list with ',' inside non-ASCII display names must not be split.

        Three recipients where two have both a literal ',' and non-ASCII chars
        in their names. A naive splitter that decodes encoded-words before
        splitting on ',' (or that ignores quotes) would yield more than three
        addresses.
        """
        addresses = parse_addresses(
            '"Doe, Jané" <jane@example.com>, '
            '"=?utf-8?q?M=C3=BCller=2C_Frank?=" <frank@example.com>, '
            "third@example.com"
        )
        assert len(addresses) == 3
        assert addresses[0] == ("Doe, Jané", "jane@example.com")
        assert addresses[1] == ("Müller, Frank", "frank@example.com")
        assert addresses[2] == ("", "third@example.com")

    # RFC 5322 Group Syntax Tests
    # These test cases handle email headers like "undisclosed-recipients:;"
    # which are valid RFC 5322 group syntax used to hide recipients.

    def test_parse_address_undisclosed_recipients(self):
        """Test parsing undisclosed-recipients:; returns empty."""
        name, email_addr = parse_address("undisclosed-recipients:;")
        assert name == ""
        assert email_addr == ""

    def test_parse_address_empty_group(self):
        """Test parsing empty group :; returns empty."""
        name, email_addr = parse_address(":;")
        assert name == ""
        assert email_addr == ""

    def test_parse_address_group_with_space(self):
        """Test parsing group with space in name."""
        name, email_addr = parse_address("undisclosed recipients:;")
        assert name == ""
        assert email_addr == ""

    def test_group_syntax_detection_is_linear_not_quadratic(self):
        """Regression (ReDoS): the group-syntax detection used an unanchored
        greedy ``[^@:,]*:`` prefix that ``.search()`` re-scanned from every
        offset, O(n^2), on a long run with a trailing ``;`` but no matching
        ``:``: 100 KB took ~30 s before the anchor fix. Assert both entry
        points stay well under a second, and a colon-in-the-middle variant
        (which defeats a naive ``":" in s`` guard) too. The inputs fit
        under ``max_address_list_bytes``, so the final ``;`` is read.
        """
        for hostile in ("a" * 99_998 + ";", "a" * 49_997 + ":" + "b" * 50_000 + ";"):
            assert len(hostile) < 100_000
            start = time.perf_counter()
            parse_address(hostile)
            parse_addresses(hostile)
            elapsed = time.perf_counter() - start
            assert elapsed < 1.0, f"group-syntax parse took {elapsed:.1f}s (ReDoS?)"

    def test_group_syntax_anchored_after_comma(self):
        """The group name is recognised at string-start or just after a comma
        (its RFC position); the anchor that makes this linear must not change
        that behaviour."""
        assert parse_addresses("Team: a@x.com, b@y.com;") == [
            ("", "a@x.com"),
            ("", "b@y.com"),
        ]
        assert parse_addresses("u@a.com, Grp: b@c.com;") == [
            ("", "u@a.com"),
            ("", "b@c.com"),
        ]

    def test_parse_address_malformed_group_colon_gt(self):
        """Test parsing malformed group syntax with :> instead of :;"""
        name, email_addr = parse_address("undisclosed-recipients:>")
        assert name == ""
        assert email_addr == ""

    def test_parse_addresses_undisclosed_recipients(self):
        """Test parsing undisclosed-recipients:; returns empty list."""
        addresses = parse_addresses("undisclosed-recipients:;")
        assert not addresses

    def test_parse_addresses_group_with_members(self):
        """Test parsing group syntax extracts member addresses."""
        addresses = parse_addresses("Group: user1@example.com, user2@example.com;")
        assert len(addresses) == 2
        assert addresses[0] == ("", "user1@example.com")
        assert addresses[1] == ("", "user2@example.com")

    def test_parse_addresses_mixed_normal_and_group(self):
        """Test parsing mix of normal addresses and group syntax."""
        addresses = parse_addresses("test@example.com, undisclosed-recipients:;")
        assert len(addresses) == 1
        assert addresses[0] == ("", "test@example.com")

    def test_parse_addresses_normal_group_normal(self):
        """Test parsing normal, group, normal pattern."""
        addresses = parse_addresses(
            "First <a@b.com>, undisclosed-recipients:;, Last <z@y.com>"
        )
        assert len(addresses) == 2
        assert addresses[0] == ("First", "a@b.com")
        assert addresses[1] == ("Last", "z@y.com")

    def test_parse_addresses_complex_group_with_addresses(self):
        """Test parsing complex case with addresses before and after group."""
        addresses = parse_addresses("a@b.com, Group: c@d.com, e@f.com;, g@h.com")
        assert len(addresses) == 4
        assert ("", "a@b.com") in addresses
        assert ("", "c@d.com") in addresses
        assert ("", "e@f.com") in addresses
        assert ("", "g@h.com") in addresses

    def test_parse_addresses_malformed_group_colon_gt(self):
        """Test parsing malformed group syntax :> returns empty."""
        addresses = parse_addresses("undisclosed-recipients:>")
        assert not addresses

    def test_parse_addresses_malformed_group_mixed(self):
        """Test parsing mix of normal addresses and malformed :> group."""
        addresses = parse_addresses("test@example.com, undisclosed-recipients:>")
        assert len(addresses) == 1
        assert addresses[0] == ("", "test@example.com")

    def test_parse_addresses_empty_group(self):
        """Test parsing various empty group patterns."""
        assert not parse_addresses(":;")
        assert not parse_addresses(":>")
        assert not parse_addresses("test:;")
        assert not parse_addresses("Empty Group:;")

    def test_parse_address_unquoted_name_no_quotes_added(self):
        """Test that unquoted display names don't get quotes added."""
        name, email = parse_address("City of Example <contact@example.org>")
        assert name == "City of Example"
        assert email == "contact@example.org"
        # Ensure no quotes in name
        assert "'" not in name
        assert '"' not in name

    def test_parse_addresses_encoded_names_with_parentheses(self):
        """Test parsing encoded names containing parentheses."""
        to_header = (
            "=?UTF-8?Q?John_DOE_=28Organization_A=29?= <john@example.com>, "
            "=?UTF-8?Q?John_DOE_=28Organization_B=29?= <john@example.org>"
        )
        addresses = parse_addresses(to_header)
        assert len(addresses) == 2
        assert addresses[0] == ("John DOE (Organization A)", "john@example.com")
        assert addresses[1] == ("John DOE (Organization B)", "john@example.org")

    def test_parse_address_strips_single_quotes(self):
        """Test that single quotes around display names are stripped.

        Some email clients incorrectly use single quotes instead of double quotes
        for display names. We strip them for consistency.
        """
        # Single quotes should be stripped
        name, email = parse_address("'City of Example' <contact@example.org>")
        assert name == "City of Example"
        assert email == "contact@example.org"

        # Apostrophe inside name should be preserved
        name, email = parse_address("'John's Company' <john@example.org>")
        assert name == "John's Company"
        assert email == "john@example.org"

    def test_parse_address_keeps_a_dangling_single_quote(self):
        """Regression (fuzz-found): the ``;`` of ``';hello world'`` is a
        separator, so the list has two entries and the second name keeps
        only its closing quote, which quotes nothing."""
        assert parse_address("';hello world' <test@example.com>") == ("", "")
        [(name, email)] = parse_addresses("';hello world' <test@example.com>")
        assert email == "test@example.com"
        assert name == "hello world'"

    @pytest.mark.parametrize(
        "name",
        ["'John Doe' via Group", "'t Hooft", "Rock 'n'", "'", "''x"],
    )
    def test_quotes_not_around_the_whole_name_are_kept(self, name):
        """Google Groups writes ``'John Doe' via Group``."""
        assert parse_address(f'"{name}" <j@x.test>') == (name, "j@x.test")

    def test_parse_addresses_strips_single_quotes(self):
        """Test that single quotes are stripped from multiple addresses."""
        addresses = parse_addresses(
            "'Company A' <a@example.com>, 'Company B' <b@example.com>"
        )
        assert len(addresses) == 2
        assert addresses[0] == ("Company A", "a@example.com")
        assert addresses[1] == ("Company B", "b@example.com")

    def test_parse_addresses_drops_bare_tokens(self):
        """Bare tokens inside an address list must be dropped, not kept.

        Stdlib's lenient ``getaddresses`` lifts bare tokens like the
        ``B`` in ``A <a@b>, B, C <c@d>`` into the addr slot of an
        entry. They are never legitimate recipients; the parser must
        skip them so callers don't end up trying to send to ``B``.
        """
        addresses = parse_addresses(
            "Alice <a@example.com>, junk-token, Bob <b@example.com>"
        )
        assert addresses == [
            ("Alice", "a@example.com"),
            ("Bob", "b@example.com"),
        ]

    def test_parse_addresses_drops_entries_without_at_sign(self):
        """Every returned entry must contain a real addr-spec (``@``)."""
        addresses = parse_addresses(
            "valid@example.com, no-at-sign-here, also@example.com"
        )
        for _name, addr in addresses:
            assert "@" in addr
        emails = [addr for _name, addr in addresses]
        assert emails == ["valid@example.com", "also@example.com"]


# ---------------------------------------------------------------------------
# Any input: no crash, and the result keeps its shape
# ---------------------------------------------------------------------------

email_local_part = st.text(
    alphabet=st.sampled_from(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._%+-"
    ),
    min_size=1,
    max_size=64,
)

email_domain = st.text(
    alphabet=st.sampled_from(
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789.-"
    ),
    min_size=3,
    max_size=255,
)

email_address = st.builds(
    lambda local, domain: f"{local}@{domain}",
    email_local_part,
    email_domain,
)

display_name = st.text(min_size=0, max_size=100)

email_with_name = st.one_of(
    email_address,
    st.builds(
        lambda name, email: f"{name} <{email}>",
        display_name,
        email_address,
    ),
    st.builds(
        lambda name, email: f'"{name}" <{email}>',
        display_name,
        email_address,
    ),
    st.builds(
        lambda name, email: f"'{name}' <{email}>",
        display_name,
        email_address,
    ),
)

group_syntax = st.one_of(
    st.just("undisclosed-recipients:;"),
    st.just("undisclosed-recipients:>"),
    st.builds(
        lambda name: f"{name}:;",
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz -", min_size=1, max_size=30),
    ),
    st.builds(
        lambda name, emails: f"{name}: {emails};",
        st.text(alphabet="abcdefghijklmnopqrstuvwxyz ", min_size=1, max_size=20),
        st.lists(email_address, min_size=1, max_size=3).map(", ".join),
    ),
)

chaotic_address = st.one_of(
    email_with_name,
    group_syntax,
    st.text(max_size=500),  # Completely random text
    st.binary(max_size=200).map(
        lambda b: b.decode("utf-8", errors="replace")
    ),  # Random bytes as text
    st.lists(st.one_of(email_with_name, group_syntax), min_size=1, max_size=10).map(
        ", ".join
    ),
)

# Null bytes, control characters, any code point.
evil_text = st.one_of(
    st.text(max_size=2000),
    st.binary(max_size=1000).map(
        lambda b: b.decode("latin-1")
    ),  # All byte values as chars
    st.text(
        alphabet=st.characters(blacklist_categories=()), max_size=1000
    ),  # All unicode
    st.just("\x00" * 100),  # Null bytes
    st.just("\r\n" * 50),  # CRLF spam
    st.just("<" * 100 + ">" * 100),  # Angle bracket spam
    st.just("@" * 100),  # At sign spam
    st.just(":" * 50 + ";" * 50),  # Group syntax chars
    st.text(
        alphabet="\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d",
        max_size=200,
    ),  # Control chars
)


@pytest.mark.fuzz
class TestAddressParserFuzzing:
    """Fuzz tests for email address parsing functions."""

    @given(address=chaotic_address)
    @settings(**FUZZ_SETTINGS)
    def test_parse_email_address_never_crashes(self, address):
        """parse_address should never crash on any input."""
        result = parse_address(address)

        # Should always return a tuple of two strings
        assert isinstance(result, tuple)
        assert len(result) == 2
        assert isinstance(result[0], str)
        assert isinstance(result[1], str)

    @given(address=evil_text)
    @settings(**FUZZ_SETTINGS)
    def test_parse_email_address_evil_input(self, address):
        """parse_address should handle evil input."""
        result = parse_address(address)
        assert isinstance(result, tuple)
        assert len(result) == 2

    @given(addresses=chaotic_address)
    @settings(**FUZZ_SETTINGS)
    def test_parse_email_addresses_never_crashes(self, addresses):
        """parse_addresses should never crash on any input."""
        result = parse_addresses(addresses)

        # Should always return a list
        assert isinstance(result, list)

        # Each item should be a tuple of two strings
        for item in result:
            assert isinstance(item, tuple)
            assert len(item) == 2
            assert isinstance(item[0], str)
            assert isinstance(item[1], str)

    @given(addresses=evil_text)
    @settings(**FUZZ_SETTINGS)
    def test_parse_email_addresses_evil_input(self, addresses):
        """parse_addresses should handle evil input."""
        result = parse_addresses(addresses)
        assert isinstance(result, list)


@pytest.mark.fuzz
class TestAddressEdgeCasesFuzzing:
    """Fuzz tests targeting specific email address edge cases."""

    @given(
        prefix=st.text(max_size=100),
        suffix=st.sampled_from(
            [":;", ":>", ":", ";", ">", "", ":<", ":@", ": ;", ": >", ";;", ">>"]
        ),
    )
    @settings(**FUZZ_SETTINGS)
    def test_group_syntax_variants(self, prefix, suffix):
        """Test various group syntax patterns."""
        address = f"{prefix}{suffix}"
        result = parse_addresses(address)
        assert isinstance(result, list)

    @given(
        # Filter angle brackets out of the display-name strategy: with
        # ``<`` / ``>`` in the name, ``getaddresses`` confuses the
        # display-name with the angle-addr and the outer-quote strip
        # contract no longer applies. This test pins the "single quotes
        # around the whole name are stripped" rule, not the
        # angle-bracket parsing.
        name=evil_text.filter(lambda s: "<" not in s and ">" not in s),
        quote_style=st.sampled_from(["'", '"', "", "`", "''", '""']),
    )
    @settings(**FUZZ_SETTINGS)
    def test_quoted_names(self, name, quote_style):
        """Test various quoting styles for display names."""
        if quote_style:
            address = f"{quote_style}{name}{quote_style} <test@example.com>"
        else:
            address = f"{name} <test@example.com>"

        result = parse_address(address)
        assert isinstance(result, tuple)
        assert len(result) == 2

        # If we used single quotes, they should be stripped
        if quote_style == "'" and name and "'" not in name:
            assert not result[0].startswith("'")
            assert not result[0].endswith("'")

    @given(
        encoded_part=st.text(max_size=200),
        encoding=st.sampled_from(
            ["UTF-8", "ISO-8859-1", "UNKNOWN", "", "utf8", "ASCII"]
        ),
        method=st.sampled_from(["Q", "B", "q", "b", "", "X"]),
    )
    @settings(**FUZZ_SETTINGS)
    def test_encoded_headers(self, encoded_part, encoding, method):
        """Test RFC 2047 encoded header patterns."""
        header = f"=?{encoding}?{method}?{encoded_part}?= <test@example.com>"
        result = parse_address(header)
        assert isinstance(result, tuple)

    @given(
        num_recipients=st.integers(min_value=0, max_value=100),
    )
    @settings(max_examples=500, deadline=None)
    def test_many_recipients(self, num_recipients):
        """Test parsing many recipients."""
        recipients = ", ".join([f"user{i}@example.com" for i in range(num_recipients)])
        result = parse_addresses(recipients)
        assert isinstance(result, list)
        if num_recipients > 0:
            assert len(result) == num_recipients

    @given(
        local=st.text(max_size=100),
        domain=st.text(max_size=100),
    )
    @settings(**FUZZ_SETTINGS)
    def test_malformed_email_addresses(self, local, domain):
        """Test malformed email address patterns."""
        patterns = [
            f"{local}@{domain}",
            f"{local}@@{domain}",
            f"@{domain}",
            f"{local}@",
            f"<{local}@{domain}>",
            f"{local}@{domain}@extra",
            f"  {local}@{domain}  ",
        ]
        for pattern in patterns:
            result = parse_address(pattern)
            assert isinstance(result, tuple)
            assert len(result) == 2

    @given(
        chars=st.text(alphabet="<>()[]@:;,\"'\\", max_size=50),
    )
    @settings(**FUZZ_SETTINGS)
    def test_special_character_combinations(self, chars):
        """Test combinations of special email characters."""
        result = parse_address(chars)
        assert isinstance(result, tuple)
        result = parse_addresses(chars)
        assert isinstance(result, list)


@pytest.mark.fuzz
class TestAddrSpecMailboxCount:
    """The invariant behind :func:`is_valid_addr_spec`.

    The predicate's job is not "looks like an address", it is "this is
    **one** mailbox, safe to place in a header as it stands". So the
    property to hold it to is arithmetic: put an accepted value next to
    one other recipient in a mailbox-list, and a reader must count
    exactly two. Anything that can end up quoting, or being quoted by,
    its neighbour breaks that count, which is how an unterminated
    quoted-string local-part hid a recipient before it was rejected.
    """

    @given(
        interior=st.text(
            alphabet=st.sampled_from('abc \\",;<>@.()[]:'),
            max_size=12,
        )
    )
    @settings(**FUZZ_SETTINGS)
    def test_accepted_quoted_local_part_is_exactly_one_mailbox(self, interior):
        addr = f'"{interior}"@e.co'
        if not is_valid_addr_spec(addr):
            return
        pairs = getaddresses([f"{addr}, victim@x.co"])
        assert len(pairs) == 2, f"{addr!r} did not stay one mailbox: {pairs!r}"
        assert pairs[-1][1] == "victim@x.co"

    @given(
        interior=st.text(
            alphabet=st.sampled_from("ab1.:,;<>@()[]\\\"' "),
            max_size=12,
        )
    )
    @settings(**FUZZ_SETTINGS)
    def test_accepted_domain_literal_is_exactly_one_mailbox(self, interior):
        """Same arithmetic, for the other bracketed form.

        A comma or a paren inside ``[...]`` is legal dtext, but a reader
        that does not track literal brackets cuts the list or opens a
        comment there, which is how ``x@[a,b]`` next to a second
        recipient collapsed to zero recovered mailboxes before those
        characters were rejected.
        """
        addr = f"a@[{interior}]"
        if not is_valid_addr_spec(addr):
            return
        pairs = getaddresses([f"{addr}, victim@x.co"])
        assert len(pairs) == 2, f"{addr!r} did not stay one mailbox: {pairs!r}"
        assert pairs[-1][1] == "victim@x.co"
