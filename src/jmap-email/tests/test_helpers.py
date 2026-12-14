"""Tests for the null-safe JMAP shape accessors in
:mod:`jmap_email.helpers`.

These helpers are the documented consumer-facing affordance over a
``parse_email`` output dict; their contract (never raises, returns
defaults on absence, accepts only well-typed input) is what
downstream callers rely on.
"""

from datetime import datetime, timedelta, timezone

import pytest

import jmap_email.helpers as helpers_module
from jmap_email.helpers import (
    body_part_text,
    body_text_joined,
    find_header,
    find_headers,
    first_address,
    first_address_email,
    first_address_name,
    first_msgid,
    has_header,
    msgid_chain,
    now_sent_at,
    repeated_once_only_headers,
    sent_at_to_datetime,
    single_from_address,
)
from jmap_email.options import ParseOptions
from jmap_email.parser import parse_email


def _parsed(*from_values: str) -> dict:
    head = "".join(f"From: {value}\r\n" for value in from_values)
    parsed = parse_email(f"{head}Subject: t\r\n\r\nbody\r\n".encode())
    assert parsed is not None
    return dict(parsed)


class TestSingleFromAddress:
    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("Alice <alice@x.com>", {"name": "Alice", "email": "alice@x.com"}),
            ("alice@x.com", {"name": None, "email": "alice@x.com"}),
            (
                "victim@bank.com <attacker@evil.co>",
                {"name": None, "email": "attacker@evil.co"},
            ),
        ],
    )
    def test_one_mailbox(self, value, expected):
        assert single_from_address(_parsed(value)) == expected

    @pytest.mark.parametrize(
        "value",
        [
            "a@x.com, b@y.com",
            "a@x.com; b@y.com",
            "attacker@evil.co; victim@bank.com",
            # One entry is not a mailbox: the list that is left looks
            # like one author, but the field named two.
            "victim@bank.com, <attacker@evil.co",
            "Team: a@x.com;",
            "<a@x.com> <b@y.com>",
            "John <a@x.com> <b@y.com>",
            "a@x.com, b@",
            # One address to rspamd, two entries to the stdlib.
            "Doe, John <j@x.com>",
            "a@x.com, garbage",
            "",
            # A domain rspamd reads otherwise (MalformedFromAddressDefect).
            "ceo@bank .test",
            "ceo@bank(x).test",
            "<@relay.test:ceo@bank.test>",
            "ceo@banK.test",
        ],
    )
    def test_anything_but_one_mailbox(self, value):
        assert single_from_address(_parsed(value)) is None

    def test_two_from_fields(self):
        assert single_from_address(_parsed("a@x.com", "a@x.com")) is None

    def test_no_from_field(self):
        parsed = parse_email(b"Subject: t\r\n\r\nbody\r\n")
        assert single_from_address(parsed) is None

    def test_built_message_without_headers(self):
        """A JMAP dict built by a caller has no ``headers``: its ``from``
        must hold exactly one entry."""
        alice = {"name": "Alice", "email": "alice@x.com"}
        assert single_from_address({"from": [alice]}) == alice
        assert single_from_address({"from": [alice, alice]}) is None
        assert single_from_address({"from": [{"name": "x"}]}) is None
        assert single_from_address({"from": None}) is None
        assert single_from_address({"from": [{"email": "not-an-email"}]}) is None
        assert single_from_address({"from": [{"email": "a@x.com, b@y.com"}]}) is None

    @pytest.mark.parametrize("name", [5, ["x"], {"x": 1}, None])
    def test_built_message_name_that_is_no_string(self, name):
        assert single_from_address({"from": [{"name": name, "email": "a@x.com"}]}) == {
            "name": None,
            "email": "a@x.com",
        }

    def test_parse_options_are_applied(self):
        """The From field is read again under the caller's options: an
        address the parse dropped for being over the cap is no author."""
        tight = ParseOptions(max_address_list_bytes=8)
        parsed = parse_email(b"From: a@example.com\r\n\r\nbody\r\n", options=tight)
        assert parsed["from"] == []
        assert single_from_address(parsed, options=tight) is None
        assert single_from_address(parsed) == {"name": None, "email": "a@example.com"}

    @pytest.mark.parametrize("value", [None, 5, "a@x.com", [], {"headers": "x"}])
    def test_never_raises(self, value):
        assert single_from_address(value) is None


class TestFirstAddress:
    def test_picks_first_with_email(self):
        addrs = [
            {"name": "Alice", "email": "alice@x.com"},
            {"name": "Bob", "email": "bob@x.com"},
        ]
        assert first_address(addrs) == addrs[0]

    def test_skips_entries_without_email(self):
        """A leading entry with no ``email`` field is skipped — the
        first usable mailbox wins."""
        addrs = [{"name": "no email"}, {"email": "real@x.com"}]
        assert first_address(addrs) == {"email": "real@x.com"}

    def test_empty_input_returns_none(self):
        assert first_address(None) is None
        assert first_address([]) is None

    def test_first_address_email_and_name(self):
        addrs = [{"name": "Alice", "email": "alice@x.com"}]
        assert first_address_email(addrs) == "alice@x.com"
        assert first_address_name(addrs) == "Alice"

    def test_first_address_email_empty_when_absent(self):
        assert first_address_email(None) == ""
        assert first_address_name(None) == ""


class TestMsgIds:
    def test_first_msgid_picks_first_non_empty(self):
        assert first_msgid(["", "a@x", "b@x"]) == "a@x"

    def test_first_msgid_rejects_scalar(self):
        """JMAP ``MessageIds`` is ``String[]``; a scalar string is
        treated as malformed input, NOT iterated character-by-character."""
        assert first_msgid("a@x") == ""

    def test_first_msgid_empty_list_returns_empty(self):
        assert first_msgid([]) == ""
        assert first_msgid(None) == ""

    def test_msgid_chain_wraps_in_angle_brackets(self):
        """The JMAP wire shape strips angle brackets; the chain helper
        re-adds them to produce the RFC 5322 ``References`` form."""
        assert msgid_chain(["a@x", "b@x"]) == "<a@x> <b@x>"

    def test_msgid_chain_does_not_double_wrap(self):
        """Already-wrapped ids stay single-wrapped."""
        assert msgid_chain(["<a@x>", "b@x"]) == "<a@x> <b@x>"

    def test_msgid_chain_drops_empty_entries(self):
        assert msgid_chain(["", "a@x", None, "b@x"]) == "<a@x> <b@x>"


class TestSentAt:
    def test_iso_string_parses(self):
        dt = sent_at_to_datetime("2026-06-08T12:00:00+00:00")
        assert dt == datetime(2026, 6, 8, 12, 0, tzinfo=timezone.utc)

    def test_datetime_passes_through(self):
        original = datetime(2026, 6, 8, 12, 0, tzinfo=timezone.utc)
        assert sent_at_to_datetime(original) is original

    def test_returns_none_on_garbage(self):
        assert sent_at_to_datetime("not a date") is None
        assert sent_at_to_datetime("") is None
        assert sent_at_to_datetime(None) is None

    def test_returns_none_on_unsupported_type(self):
        assert sent_at_to_datetime(12345) is None


class TestHeaderLookup:
    def _parsed(self):
        return {
            "headers": [
                {"name": "From", "value": "a@x"},
                {"name": "Received", "value": "first"},
                {"name": "Received", "value": "second"},
                {"name": "X-Custom", "value": "foo"},
            ]
        }

    def test_find_header_is_case_insensitive(self):
        parsed = self._parsed()
        assert find_header(parsed, "received") == "first"
        assert find_header(parsed, "RECEIVED") == "first"
        assert find_header(parsed, "from") == "a@x"

    def test_find_header_returns_empty_when_absent(self):
        assert find_header(self._parsed(), "Subject") == ""
        assert find_header({}, "Subject") == ""

    def test_find_headers_returns_all_in_document_order(self):
        parsed = self._parsed()
        assert find_headers(parsed, "received") == ["first", "second"]

    def test_find_headers_returns_empty_list_when_absent(self):
        assert find_headers({}, "Subject") == []

    def test_has_header_true_and_false(self):
        parsed = self._parsed()
        assert has_header(parsed, "Received") is True
        assert has_header(parsed, "DKIM-Signature") is False
        assert has_header({}, "Subject") is False


class TestRepeatedOnceOnlyHeaders:
    def test_names_every_repeated_field_of_rfc5322_3_6_shown_once(self):
        """To, Cc and Bcc are read as one list, Reply-To fields shown only
        when they agree."""
        once_only = [
            "From",
            "Sender",
            "Reply-To",
            "To",
            "Cc",
            "Bcc",
            "Message-ID",
            "In-Reply-To",
            "References",
            "Subject",
            "Date",
        ]
        merged = {"reply-to", "to", "cc", "bcc"}
        raw = "".join(f"{n}: x\r\n{n.upper()}: y\r\n" for n in once_only).encode()
        assert repeated_once_only_headers(parse_email(raw + b"\r\nb\r\n")) == sorted(
            n.lower() for n in once_only if n.lower() not in merged
        )

    def test_fields_allowed_more_than_once_are_not_named(self):
        raw = (
            b"From: a@x.example\r\nSubject: s\r\n"
            b"Received: one\r\nReceived: two\r\nComments: c\r\nComments: d\r\n"
            b"Keywords: k\r\nKeywords: l\r\nX-Foo: 1\r\nX-Foo: 2\r\n\r\nb\r\n"
        )
        assert repeated_once_only_headers(parse_email(raw)) == []

    def test_headers_of_an_attached_message_do_not_count(self):
        raw = (
            b"From: a@x.example\r\nSubject: s\r\nMIME-Version: 1.0\r\n"
            b"Content-Type: message/rfc822\r\n\r\n"
            b"From: b@x.example\r\nSubject: t\r\n\r\ninner\r\n"
        )
        assert repeated_once_only_headers(parse_email(raw)) == []

    @pytest.mark.parametrize(
        "value",
        [None, {}, {"headers": 5}, {"headers": [1, {"name": 5}, {"name": "From"}]}],
    )
    def test_wrong_shapes(self, value):
        assert repeated_once_only_headers(value) == []


class TestBodyAccess:
    """Pin the projection-transparent body accessor."""

    def test_inline_content_path(self):
        """``body_values=False`` projection: read ``content`` inline."""
        parsed = {"textBody": [{"partId": "1", "content": "hello"}]}
        assert body_part_text(parsed, parsed["textBody"][0]) == "hello"

    def test_body_values_path(self):
        """``body_values=True`` (spec-default) projection: read from
        ``bodyValues[partId]``."""
        parsed = {
            "textBody": [{"partId": "p7"}],
            "bodyValues": {
                "p7": {
                    "value": "from side table",
                    "isEncodingProblem": False,
                    "isTruncated": False,
                }
            },
        }
        assert body_part_text(parsed, parsed["textBody"][0]) == "from side table"

    def test_inline_wins_over_body_values(self):
        """Mixed-projection input: the inline ``content`` field is
        authoritative. ``bodyValues`` is the side-table fallback."""
        parsed = {
            "textBody": [{"partId": "1", "content": "inline"}],
            "bodyValues": {
                "1": {"value": "side", "isEncodingProblem": False, "isTruncated": False}
            },
        }
        assert body_part_text(parsed, parsed["textBody"][0]) == "inline"

    def test_returns_empty_for_truncated_part(self):
        """A M22-truncated part may carry neither ``content`` nor a
        ``partId`` — the helper returns empty rather than raising."""
        assert body_part_text({}, {"type": "text/plain"}) == ""

    def test_returns_empty_on_non_dict_part(self):
        assert body_part_text({}, None) == ""
        assert body_part_text({}, "garbage") == ""  # type: ignore[arg-type]

    def test_bytes_content_returns_empty(self):
        """Attachments carry ``bytes`` in ``content``; this helper is
        text-only and returns empty for those — call sites use a
        different path for binary bodies."""
        att = {"partId": "2", "content": b"\x89PNG"}
        assert body_part_text({}, att) == ""

    def test_body_text_joined_concatenates_textBody(self):
        parsed = {
            "textBody": [
                {"partId": "1", "content": "alpha"},
                {"partId": "2", "content": "beta"},
            ]
        }
        assert body_text_joined(parsed) == "alphabeta"

    def test_body_text_joined_supports_htmlBody(self):
        parsed = {"htmlBody": [{"partId": "1", "content": "<p>x</p>"}]}
        assert body_text_joined(parsed, "htmlBody") == "<p>x</p>"

    def test_body_text_joined_empty_when_key_absent(self):
        """``parse_headers`` output has no ``textBody`` at all — must
        return empty string rather than raising KeyError."""
        assert body_text_joined({}) == ""

    def test_body_text_joined_walks_through_body_values(self):
        parsed = {
            "textBody": [{"partId": "1"}, {"partId": "2"}],
            "bodyValues": {
                "1": {
                    "value": "alpha",
                    "isEncodingProblem": False,
                    "isTruncated": False,
                },
                "2": {
                    "value": "beta",
                    "isEncodingProblem": False,
                    "isTruncated": False,
                },
            },
        }
        assert body_text_joined(parsed) == "alphabeta"


if __name__ == "__main__":
    pytest.main()


class TestAccessorsAreNullSafe:
    """The module's documented guarantee: no accessor ever raises.

    Regression: ``find_header``/``find_headers``/``has_header``/
    ``body_text_joined`` called ``.get`` on their first argument
    unguarded, so they raised ``AttributeError`` on ``None`` — which is
    exactly what ``parse_email`` returns for unparseable input, making
    ``find_header(parse_email(raw), "Subject")`` crash on the one input
    the null-safe accessors exist to survive.
    """

    def test_header_accessors_on_none(self):
        assert find_header(None, "Subject") == ""
        assert find_headers(None, "Subject") == []
        assert has_header(None, "Subject") is False

    def test_body_accessors_on_none(self):
        assert body_text_joined(None) == ""
        assert body_part_text(None, {"partId": "1"}) == ""

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param(None, id="none"),
            pytest.param("", id="str"),
            pytest.param(0, id="int"),
            pytest.param([], id="list"),
            pytest.param([{"name": "Subject"}], id="list-of-dicts"),
            # Truthy non-iterables: caught by an ``isinstance`` guard, not
            # by a falsiness check. ``first_address`` iterated these and
            # raised TypeError.
            pytest.param(5, id="truthy-int"),
            pytest.param(True, id="truthy-bool"),
            pytest.param(3.5, id="truthy-float"),
            pytest.param("a@b.co", id="truthy-str"),
        ],
    )
    def test_no_accessor_raises_on_wrong_shape(self, value):
        assert find_header(value, "Subject") == ""
        assert find_headers(value, "Subject") == []
        assert has_header(value, "Subject") is False
        assert body_text_joined(value) == ""
        assert first_address(value) is None
        assert first_msgid(value) == ""

    def test_body_text_joined_with_non_list_key(self):
        assert body_text_joined({"textBody": "not-a-list"}) == ""


class TestMsgidChainIsHeaderSafe:
    """``msgid_chain`` exists to be written straight into a header.

    That makes it the one accessor that must not hand back something
    unwritable. It is the same reasoning ``is_valid_msg_id`` gives for
    being strict: the caller keeps what it got and may put it somewhere
    other than ``compose_email``.
    """

    @pytest.mark.parametrize(
        ("ids", "reason"),
        [
            pytest.param(["a@x\r\nBcc: evil@x.co"], "crlf", id="crlf-injection"),
            pytest.param(["a@x\nBcc: evil@x.co"], "lf", id="lf-injection"),
            pytest.param(["a b@x"], "folds mid-id", id="internal-space"),
            pytest.param(["a\tb@x"], "folds mid-id", id="internal-tab"),
            pytest.param(["a<b@x"], "ambiguous token", id="nested-open"),
            pytest.param(["a>b@x"], "ambiguous token", id="nested-close"),
            pytest.param(["a\x00b@x"], "control char", id="nul"),
        ],
    )
    def test_unwritable_entries_are_dropped(self, ids, reason):
        assert msgid_chain(ids) == "", reason

    def test_good_entries_survive_a_dropped_neighbour(self):
        assert msgid_chain(["a@x", "b\r\nc@x", "d@x"]) == "<a@x> <d@x>"

    @pytest.mark.parametrize(
        ("ids", "expected"),
        [
            pytest.param(["a@x"], "<a@x>", id="bare"),
            pytest.param(["<a@x>"], "<a@x>", id="already-wrapped"),
            pytest.param(["a@x", "b@x"], "<a@x> <b@x>", id="chain"),
            # obs-id-left: real Outlook/MAPI ids carry several "@".
            pytest.param(["foo$@local@domain"], "<foo$@local@domain>", id="multi-at"),
            # No "@" at all is malformed but harmless; a reassembly helper
            # should not silently lose it.
            pytest.param(["12345"], "<12345>", id="no-at"),
        ],
    )
    def test_legitimate_ids_round_trip(self, ids, expected):
        assert msgid_chain(ids) == expected

    def test_output_can_be_written_into_a_header(self):
        """The end-to-end promise: whatever comes out is emittable."""
        from email.parser import BytesParser
        from email.policy import default as default_policy

        chain = msgid_chain(["a@x", "evil\r\nBcc: x@y.co", "b@x"])
        raw = f"References: {chain}\r\n\r\n".encode()
        parsed = BytesParser(policy=default_policy).parsebytes(raw)
        assert parsed["Bcc"] is None
        assert len(parsed.keys()) == 1


class TestSentAtToDatetimeIsAlwaysAware:
    """The docstring promises tz-aware; a naive return breaks callers.

    ``datetime.fromisoformat`` yields a naive object for an input with no
    offset, and mixing that into a comparison with an aware datetime
    raises ``TypeError`` at the call site rather than here.
    """

    @pytest.mark.parametrize(
        "value",
        [
            pytest.param("2026-01-01T00:00:00+00:00", id="with-offset"),
            pytest.param("2026-01-01T00:00:00", id="no-offset"),
            pytest.param("2026-01-01", id="bare-date"),
            pytest.param("2026-01-01T00:00:00+02:00", id="non-utc-offset"),
        ],
    )
    def test_result_is_always_comparable_to_an_aware_datetime(self, value):
        result = sent_at_to_datetime(value)
        assert result is not None
        assert result.utcoffset() is not None
        # The property that actually matters at the call site.
        assert isinstance(result < datetime.now(timezone.utc), bool)

    def test_naive_datetime_input_is_stamped_utc(self):
        assert sent_at_to_datetime(datetime(2026, 1, 1)) == datetime(
            2026, 1, 1, tzinfo=timezone.utc
        )

    def test_aware_datetime_input_keeps_its_offset(self):
        aware = datetime(2026, 1, 1, tzinfo=timezone(timedelta(hours=2)))
        assert sent_at_to_datetime(aware) == aware
        assert sent_at_to_datetime(aware).utcoffset() == timedelta(hours=2)

    def test_unparseable_still_returns_none(self):
        assert sent_at_to_datetime("not a date") is None
        assert sent_at_to_datetime(None) is None


class TestNowSentAt:
    def test_formats_current_utc_time(self, monkeypatch):
        class _Frozen(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime(2026, 1, 2, 3, 4, 5, tzinfo=tz)

        monkeypatch.setattr(helpers_module, "datetime", _Frozen)
        assert now_sent_at() == "2026-01-02T03:04:05+00:00"

    def test_real_clock_is_aware_utc(self):
        """The value itself is checked on a frozen clock above."""
        value = datetime.fromisoformat(now_sent_at())
        assert value.utcoffset() == timedelta(0)


class TestMsgidChain:
    @pytest.mark.parametrize("ids", [None, [], "a@example.com", ("a@example.com",)])
    def test_non_list_or_empty_gives_empty_chain(self, ids):
        assert msgid_chain(ids) == ""

    def test_entry_empty_after_unwrapping_is_dropped(self):
        assert msgid_chain(["<>", "   ", "a@example.com"]) == "<a@example.com>"


class TestNonDictHeaderEntries:
    _EMAIL = {
        "headers": [
            "Subject: raw string",
            None,
            ["Subject", "list"],
            {"name": "Subject", "value": "kept"},
        ]
    }

    def test_find_header_skips_non_dict_entries(self):
        assert find_header(self._EMAIL, "subject") == "kept"

    def test_find_headers_skips_non_dict_entries(self):
        assert find_headers(self._EMAIL, "SUBJECT") == ["kept"]

    def test_has_header_is_false_when_only_non_dicts_match(self):
        assert has_header({"headers": ["Subject: x", 3]}, "subject") is False


class TestBodyPartTextMalformedBodyValues:
    @pytest.mark.parametrize("body_values", [["v"], "v", 5, None])
    def test_body_values_not_a_dict(self, body_values):
        email = {"bodyValues": body_values}
        assert body_part_text(email, {"partId": "1"}) == ""

    @pytest.mark.parametrize("entry", ["text", ["text"], None, 5])
    def test_entry_not_a_dict(self, entry):
        email = {"bodyValues": {"1": entry}}
        assert body_part_text(email, {"partId": "1"}) == ""
