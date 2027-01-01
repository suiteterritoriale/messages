"""Tests for the ``backfill_contacts`` management command."""
# pylint: disable=redefined-outer-name

import datetime
import json
from io import StringIO
from unittest.mock import patch

from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import override_settings
from django.utils import timezone

import pytest
import responses

from core import factories, models
from core.management.commands.backfill_contacts import (
    MAX_FAILURES_IN_A_ROW,
    RETRY_DELAYS,
)

pytestmark = pytest.mark.django_db

HISTORY_URL = "http://contacts.test/external_api/v1.0/interactions/history/"
UNKNOWN_USER = {"errors": [{"code": "unknown_user"}]}
PERMISSION_DENIED = {"errors": [{"code": "permission_denied"}]}


@pytest.fixture(autouse=True)
def contacts():
    """Contacts is configured, and its answers are mocked."""
    cache.clear()
    with (
        override_settings(
            CONTACTS_BASE_URL="http://contacts.test",
            CONTACTS_CHANNEL_ID="channel-id",
            CONTACTS_CHANNEL_API_KEY="secret",
        ),
        responses.RequestsMock(assert_all_requests_are_fired=False) as mock,
    ):
        yield mock
    cache.clear()


@pytest.fixture(autouse=True)
def sleep():
    """The command does not wait before it tries again."""
    with patch("core.management.commands.backfill_contacts.time.sleep") as mock:
        yield mock


def writer(email, **kwargs):
    """A user who wrote to someone yesterday."""
    user = factories.UserFactory(email=email, **kwargs)
    message = factories.MessageFactory(sender_user=user, is_sender=True)
    # Set at creation, whatever the factory gets.
    models.Message.objects.filter(id=message.id).update(
        created_at=timezone.now() - datetime.timedelta(days=1)
    )
    factories.MessageRecipientFactory(
        message=message, type=models.MessageRecipientTypeChoices.TO
    )
    return user


def run(**options):
    """Run the command and return what it prints."""
    out = StringIO()
    call_command("backfill_contacts", stdout=out, stderr=out, **options)
    return out.getvalue()


def reported(contacts):
    """The users Contacts was called for, in order."""
    return [json.loads(call.request.body)["on_behalf_of"] for call in contacts.calls]


def test_every_user(contacts):
    """Each active user who logged in gets their history sent, oldest first."""
    contacts.post(HISTORY_URL, status=204)
    writer("a@x.example")
    writer("b@x.example")
    writer("inactive@x.example", is_active=False)
    writer("never.logged.in@x.example", sub=None)
    writer(None)
    writer("")
    factories.UserFactory(email="silent@x.example")

    output = run()

    assert reported(contacts) == ["a@x.example", "b@x.example"]
    assert (
        "3 users: 2 sent (2 addresses), 1 without a history, "
        "0 unknown to Contacts, 0 failed" in output
    )


def test_one_user(contacts):
    """--user keeps the user with this email, in any case."""
    contacts.post(HISTORY_URL, status=204)
    writer("a@x.example")
    writer("b@x.example")

    run(user="B@X.example")

    assert reported(contacts) == ["b@x.example"]


def test_no_such_user():
    """An email that matches nobody does not pass for a user without a history."""
    writer("never.logged.in@x.example", sub=None)

    for email in ("nobody@x.example", "never.logged.in@x.example"):
        with pytest.raises(CommandError, match="already logged in"):
            run(user=email)


def test_limit(contacts):
    """--limit keeps the oldest accounts."""
    contacts.post(HISTORY_URL, status=204)
    writer("a@x.example")
    writer("b@x.example")

    run(limit=1)

    assert reported(contacts) == ["a@x.example"]


@override_settings(CONTACTS_CHANNEL_ID=None)
def test_dry_run_needs_no_channel(contacts):
    """--dry-run counts what would be sent, and calls nobody."""
    user = writer("a@x.example")
    factories.UserFactory(email="silent@x.example")

    output = run(dry_run=True)

    assert not contacts.calls
    assert f"{user.id}: 1 addresses, 1 calls" in output
    assert (
        "2 users, 1 with a history: 1 addresses and 1 dates in 1 calls (dry run)"
        in output
    )


@override_settings(CONTACTS_CHANNEL_ID=None)
def test_no_channel():
    """Nothing starts without a channel to send through."""
    with pytest.raises(CommandError, match="CONTACTS_CHANNEL_ID"):
        run()


def test_unknown_users_are_skipped(contacts):
    """A user Contacts does not know never stops the others, however many."""
    contacts.post(HISTORY_URL, json=UNKNOWN_USER, status=403)
    users = [writer(f"{n}@x.example") for n in range(MAX_FAILURES_IN_A_ROW + 1)]

    output = run()

    assert len(contacts.calls) == len(users)
    assert "4 unknown to Contacts, 0 failed" in output
    assert f"{users[0].id}: unknown to Contacts" in output


def test_a_refused_channel_stops_the_run(contacts):
    """The next users would be refused too."""
    contacts.post(HISTORY_URL, json=PERMISSION_DENIED, status=403)
    writer("a@x.example")
    writer("b@x.example")

    with pytest.raises(CommandError, match="refuses the channel"):
        run()

    assert reported(contacts) == ["a@x.example"] * 2


def test_a_refusal_during_a_first_visit(contacts):
    """Contacts refuses a user who first comes during the call: only once."""
    contacts.post(HISTORY_URL, json=PERMISSION_DENIED, status=403)
    contacts.post(HISTORY_URL, status=204)
    writer("a@x.example")

    assert "1 sent" in run()


@pytest.mark.parametrize("status", [429, 503])
def test_contacts_down_for_a_while(contacts, sleep, status):
    """The history is sent again a little later."""
    contacts.post(HISTORY_URL, status=status)
    contacts.post(HISTORY_URL, status=204)
    writer("a@x.example")

    assert "1 sent" in run()
    sleep.assert_called_once_with(RETRY_DELAYS[0])


def test_contacts_down_for_good(contacts):
    """The run stops instead of waiting for each of the users."""
    contacts.post(HISTORY_URL, status=503)
    for n in range(MAX_FAILURES_IN_A_ROW + 1):
        writer(f"{n}@x.example")

    with pytest.raises(CommandError, match="failed for 3 users in a row"):
        run()

    assert len(contacts.calls) == MAX_FAILURES_IN_A_ROW * (1 + len(RETRY_DELAYS))


def test_a_history_contacts_finds_wrong(contacts, sleep):
    """It is not sent again, and the next users go through."""
    contacts.post(HISTORY_URL, json={"errors": []}, status=400)
    contacts.post(HISTORY_URL, status=204)
    wrong = writer("a@x.example")
    writer("b@x.example")

    output = run()

    assert reported(contacts) == ["a@x.example", "b@x.example"]
    assert "1 sent (1 addresses), 0 without a history" in output
    assert "1 failed" in output
    assert f"{wrong.id}: Contacts refused the request (HTTP 400)" in output
    sleep.assert_not_called()


def test_failures_that_are_not_in_a_row(contacts):
    """A user who goes through shows that Contacts works."""
    for _ in range(MAX_FAILURES_IN_A_ROW):
        contacts.post(HISTORY_URL, json={"errors": []}, status=400)
        contacts.post(HISTORY_URL, status=204)
    for n in range(2 * MAX_FAILURES_IN_A_ROW):
        writer(f"{n}@x.example")

    assert "3 sent (3 addresses)" in run()
