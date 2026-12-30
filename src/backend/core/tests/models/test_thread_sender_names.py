"""Tests for ``Thread.sender_names`` derivation via ``update_stats``."""

from datetime import timedelta

from django.utils import timezone

import pytest

from core import factories, models

pytestmark = pytest.mark.django_db

ALICE = {"name": "Alice", "email": "alice@example.com"}
BOB = {"name": "Bob", "email": "bob@example.com"}
CAROL = {"name": "Carol", "email": "carol@example.com"}


def _thread(*messages):
    """A thread with one message per ``(sender, flags)``, in that order."""
    thread = factories.ThreadFactory()
    start = timezone.now() - timedelta(days=1)
    for index, (sender, flags) in enumerate(messages):
        correspondent = factories.CorrespondentFactory(**sender)
        message = factories.MessageFactory(thread=thread, sender=correspondent, **flags)
        # Distinct dates, so the order does not rest on the uuid tie-break.
        models.Message.objects.filter(pk=message.pk).update(
            created_at=start + timedelta(minutes=index)
        )
    return thread


@pytest.mark.parametrize(
    "messages,expected",
    [
        ([(ALICE, {})], ["Alice"]),
        ([(ALICE, {}), (BOB, {}), (CAROL, {})], ["Alice", "Carol"]),
        ([(ALICE, {}), (ALICE, {})], ["Alice"]),
        (
            [(ALICE, {"is_spam": True}), (BOB, {}), (CAROL, {"is_trashed": True})],
            ["Bob"],
        ),
        (
            [(ALICE, {"is_trashed": True}), (BOB, {"is_trashed": True})],
            ["Alice", "Bob"],
        ),
    ],
    ids=["one", "first and last", "same twice", "spam and trash out", "all trashed"],
)
def test_first_and_last_sender(messages, expected):
    thread = _thread(*messages)

    thread.update_stats()

    assert thread.sender_names == expected


@pytest.mark.parametrize(
    "name",
    ["support@bank.test", "Support (support@bank.test)", "support＠bank.test"],
)
def test_address_stands_for_a_name_not_to_show(name):
    """Clients show these values as they are: a name holding an "@" must not
    read as another address."""
    thread = _thread(({"name": name, "email": "x@evil.test"}, {}), (BOB, {}))

    thread.update_stats()

    assert thread.sender_names == ["x@evil.test", "Bob"]


@pytest.mark.parametrize("name", [None, "", "  "])
def test_local_part_stands_for_no_name(name):
    """No name is no reason to show nothing."""
    thread = _thread(({"name": name, "email": "x@evil.test"}, {}), (BOB, {}))

    thread.update_stats()

    assert thread.sender_names == ["x", "Bob"]
