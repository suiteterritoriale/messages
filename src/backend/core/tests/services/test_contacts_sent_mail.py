"""The history of who the users wrote to, for Contacts."""
# pylint: disable=redefined-outer-name

import datetime
import json
from unittest.mock import patch

from django.core.cache import cache
from django.test import override_settings
from django.utils import timezone

import pytest
import responses

from core import factories, models
from core.services.contacts import ContactsUnavailableError, sent_mail
from core.services.contacts.client import FAILURES_THRESHOLD, UNAVAILABLE_CACHE_KEY
from core.services.contacts.sent_mail import (
    AUTO_REPLIES_SINCE,
    history_calls,
    sent_history,
    sync_other_contacts,
)

pytestmark = pytest.mark.django_db

HISTORY_URL = "http://contacts.test/external_api/v1.0/interactions/history/"
CHANNEL = {
    "CONTACTS_BASE_URL": "http://contacts.test",
    "CONTACTS_CHANNEL_ID": "channel-id",
    "CONTACTS_CHANNEL_API_KEY": "secret",
}
NOW = timezone.now().replace(microsecond=0)
TO = models.MessageRecipientTypeChoices.TO
CC = models.MessageRecipientTypeChoices.CC
BCC = models.MessageRecipientTypeChoices.BCC


@pytest.fixture(autouse=True)
def clear_cache():
    """Each test starts with Contacts deemed available."""
    cache.clear()
    yield
    cache.clear()


@pytest.fixture
def user():
    """The user whose history is read."""
    return factories.UserFactory(email="Agent@brigny.example", sub="agent-sub")


@pytest.fixture
def own_mailbox(user):
    """The mailbox holding the address of the user."""
    return factories.MailboxFactory(
        local_part="agent",
        domain=factories.MailDomainFactory(name="brigny.example"),
        users_admin=[user],
    )


@pytest.fixture
def shared_mailbox(user):
    """A mailbox the user shares with others."""
    return factories.MailboxFactory(local_part="contact", users_admin=[user])


def days_ago(days):
    """The date *days* before these tests, the same at each call."""
    return NOW - datetime.timedelta(days=days)


def sent(mailbox, *recipients, at=None, **kwargs):
    """A message sent from *mailbox*, *recipients* being addresses or (address, type)."""
    message = factories.MessageFactory(
        sender=factories.CorrespondentFactory(mailbox=mailbox, email=str(mailbox)),
        **{"is_sender": True, **kwargs},
    )
    # Set at creation, whatever the factory gets.
    models.Message.objects.filter(id=message.id).update(created_at=at or days_ago(1))
    for recipient in recipients:
        email, recipient_type = (
            recipient if isinstance(recipient, tuple) else (recipient, TO)
        )
        factories.MessageRecipientFactory(
            message=message,
            correspondent=models.Correspondent.objects.get_or_create(
                mailbox=mailbox, email=email
            )[0],
            type=recipient_type,
        )
    return message


def import_channel(mailbox):
    """The channel of an import into *mailbox*."""
    return factories.ChannelFactory(type="import", mailbox=mailbox)


def addresses(user):
    """The addresses of the history of *user*."""
    return {item["email"] for item in sent_history(user)}


def test_history(user, shared_mailbox):
    """Each address comes with its messages, the older ones only counted."""
    first, second, old = days_ago(2), days_ago(40), days_ago(500)
    sent(shared_mailbox, "ana@x.example", "bob@x.example", sender_user=user, at=first)
    sent(shared_mailbox, "bob@x.example", sender_user=user, at=second)
    sent(shared_mailbox, "bob@x.example", sender_user=user, at=old)
    sent(shared_mailbox, "carl@x.example", sender_user=user, at=old)

    assert sent_history(user) == [
        {
            "email": "ana@x.example",
            "name": "",
            "count": 1,
            "last_at": first.isoformat(),
            "recent": [{"at": first.isoformat(), "people": 2}],
        },
        {
            "email": "bob@x.example",
            "name": "",
            "count": 3,
            "last_at": first.isoformat(),
            "recent": [
                {"at": first.isoformat(), "people": 2},
                {"at": second.isoformat(), "people": 1},
            ],
        },
        {
            "email": "carl@x.example",
            "name": "",
            "count": 1,
            "last_at": old.isoformat(),
            "recent": [],
        },
    ]


def test_an_address_adds_up_across_mailboxes_and_cases(
    user, own_mailbox, shared_mailbox
):
    """One address is one item, whatever mailbox and case it was written with."""
    sent(own_mailbox, "Jean@Perso.example", sender_user=user, at=days_ago(1))
    sent(shared_mailbox, "jean@perso.example", sender_user=user, at=days_ago(2))
    sent(
        own_mailbox,
        "JEAN@perso.example",
        at=days_ago(3),
        channel=import_channel(own_mailbox),
    )

    (item,) = sent_history(user)

    assert item["email"] == "Jean@Perso.example"
    assert item["count"] == len(item["recent"]) == 3
    assert item["last_at"] == days_ago(1).isoformat()


def test_people_are_counted_as_in_a_report(user, own_mailbox):
    """Each person once, without the user, those in Bcc nor a wrong address."""
    message = sent(
        own_mailbox,
        "ana@x.example",
        ("Ana@x.example", CC),
        ("bob@x.example", CC),
        ("secret@x.example", BCC),
        ("Agent@Brigny.example", CC),
        "unicode@x.example",
        sender_user=user,
    )
    # The non-ASCII local part of an SMTPUTF8 address: Contacts takes none.
    models.Correspondent.objects.filter(email="unicode@x.example").update(
        email="jéan@x.example"
    )

    history = sent_history(user)

    assert {item["email"] for item in history} == {"ana@x.example", "bob@x.example"}
    assert [item["recent"][0]["people"] for item in history] == [2, 2]
    assert len(sent_mail.sent_message_people(message)) == 2


def test_the_user_is_nobody_they_wrote_to(user, shared_mailbox):
    """A copy the user sends themself from a shared mailbox is not counted."""
    sent(
        shared_mailbox, "ana@x.example", ("agent@brigny.example", CC), sender_user=user
    )

    (item,) = sent_history(user)

    assert (item["email"], item["recent"][0]["people"]) == ("ana@x.example", 1)


def test_names(user, own_mailbox, shared_mailbox):
    """The latest real name is kept, and the items go by name."""
    for mailbox, email, name in [
        (own_mailbox, "z@x.example", "Alix"),
        (own_mailbox, "jean.dupont@x.example", "jean.dupont"),
        (shared_mailbox, "jean.dupont@x.example", "Jean Dupont"),
        (own_mailbox, "a@x.example", "jean dupont"),
        (own_mailbox, "nameless@x.example", None),
    ]:
        factories.CorrespondentFactory(mailbox=mailbox, email=email, name=name)
    sent(
        own_mailbox,
        "z@x.example",
        "jean.dupont@x.example",
        "a@x.example",
        "nameless@x.example",
        sender_user=user,
    )
    sent(shared_mailbox, "jean.dupont@x.example", sender_user=user, at=days_ago(9))

    assert [(item["email"], item["name"]) for item in sent_history(user)] == [
        ("nameless@x.example", ""),
        ("z@x.example", "Alix"),
        ("a@x.example", "jean dupont"),
        ("jean.dupont@x.example", "Jean Dupont"),
    ]


def test_an_address_hidden_from_the_suggestions(user, own_mailbox, shared_mailbox):
    """It is left out, but still someone the others were written to with."""
    sent(own_mailbox, "ana@x.example", "hidden@x.example", sender_user=user)
    models.Correspondent.objects.filter(email="hidden@x.example").update(
        is_suggested=False
    )

    (item,) = sent_history(user)
    assert (item["email"], item["recent"][0]["people"]) == ("ana@x.example", 2)

    # Hidden in one mailbox, not in the other.
    sent(shared_mailbox, "hidden@x.example", sender_user=user)
    assert addresses(user) == {"ana@x.example", "hidden@x.example"}


@pytest.mark.parametrize(
    "fields",
    [
        {"is_draft": True},
        # A message that pretended to come from the mailbox, once imported.
        {"is_spam": True},
        {"is_sender": False},
        # Its own report may still come.
        {"at": days_ago(0)},
    ],
    ids=["draft", "spam", "received", "just sent"],
)
def test_messages_left_out(user, own_mailbox, fields):
    """Only what the user did send, and is not about to be reported."""
    sent(own_mailbox, "ana@x.example", **{"sender_user": user, **fields})

    assert not sent_history(user)


def test_messages_of_someone_else(user, own_mailbox, shared_mailbox):
    """A message goes to the address book of whoever sent it, and no other."""
    colleague = factories.UserFactory(email="other@brigny.example")
    sent(own_mailbox, "ana@x.example", sender_user=colleague)
    sent(shared_mailbox, "bob@x.example", sender_user=colleague)

    assert not sent_history(user)
    assert addresses(colleague) == {"ana@x.example", "bob@x.example"}


def test_imported_messages(user, own_mailbox, shared_mailbox):
    """The user sent those of their own mailbox. Of a shared one, nobody knows."""
    for mailbox, email in [
        (own_mailbox, "ana@x.example"),
        (shared_mailbox, "bob@x.example"),
    ]:
        # Even dated from just now: nothing else reports it.
        sent(mailbox, email, channel=import_channel(mailbox), at=timezone.now())

    assert addresses(user) == {"ana@x.example"}


def test_a_mailbox_with_the_address_of_the_user_but_no_access(user, own_mailbox):
    """The correspondents of a mailbox the user cannot open stay out."""
    sent(own_mailbox, "ana@x.example", channel=import_channel(own_mailbox))
    own_mailbox.accesses.all().delete()

    assert not sent_history(user)


@pytest.mark.parametrize("channel_type", ["api_key", "mta"])
def test_messages_sent_by_a_channel(user, own_mailbox, channel_type):
    """What an application sent from the mailbox is not from the user."""
    channel = factories.ChannelFactory(type=channel_type, mailbox=own_mailbox)
    sent(own_mailbox, "ana@x.example", channel=channel, at=days_ago(900))

    assert not sent_history(user)


def test_messages_that_do_not_tell_who_sent_them(user, own_mailbox):
    """They are from the user, unless they may be automatic replies."""
    before = AUTO_REPLIES_SINCE - datetime.timedelta(seconds=1)
    sent(own_mailbox, "ana@x.example", at=before)
    sent(own_mailbox, "bob@x.example", at=AUTO_REPLIES_SINCE)

    assert addresses(user) == {"ana@x.example"}


def test_calls_fit_the_limits_of_contacts():
    """100 addresses and 10,000 dates a call at most, nothing lost."""

    def items(count, dates):
        return [
            {"email": f"{n}@x.example", "recent": [None] * dates} for n in range(count)
        ]

    assert not list(history_calls([]))
    assert [len(call) for call in history_calls(items(201, 1))] == [100, 100, 1]
    assert [len(call) for call in history_calls(items(5, 4000))] == [2, 2, 1]
    assert [len(call) for call in history_calls(items(2, 10_000))] == [1, 1]
    many = items(700, 30)
    assert [item for call in history_calls(many) for item in call] == many


def test_an_address_with_too_many_dates(user, own_mailbox):
    """The latest dates go, and all the messages are still counted."""
    for days in (3, 1, 2):
        sent(own_mailbox, "ana@x.example", sender_user=user, at=days_ago(days))

    with patch.object(sent_mail, "MAX_HISTORY_DATES", 2):
        (item,) = sent_history(user)

    assert item["count"] == 3
    assert [event["at"] for event in item["recent"]] == [
        days_ago(1).isoformat(),
        days_ago(2).isoformat(),
    ]


@responses.activate
@override_settings(**CHANNEL)
def test_sync(user, own_mailbox):
    """The history goes in as many calls as needed, on behalf of the user."""
    responses.post(HISTORY_URL, status=204)
    sent(own_mailbox, "ana@x.example", "bob@x.example", "c@x.example", sender_user=user)

    with patch.object(sent_mail, "MAX_HISTORY_ADDRESSES", 2):
        assert sync_other_contacts(user) == 3

    bodies = [json.loads(call.request.body) for call in responses.calls]
    assert [len(body["items"]) for body in bodies] == [2, 1]
    assert {(body["kind"], body["sub"]) for body in bodies} == {
        ("email_sent", "agent-sub")
    }


@responses.activate
@override_settings(**CHANNEL)
def test_sync_without_history(user):
    """Contacts is not called for a user who wrote to nobody."""
    assert sync_other_contacts(user) == 0
    assert not responses.calls


@responses.activate
@override_settings(**CHANNEL)
def test_a_failing_sync_keeps_the_suggestions_on(user, own_mailbox):
    """The recipient field of the other users still calls Contacts."""
    responses.post(HISTORY_URL, status=503)
    sent(own_mailbox, "ana@x.example", sender_user=user)

    for _ in range(FAILURES_THRESHOLD):
        with pytest.raises(ContactsUnavailableError):
            sync_other_contacts(user)

    assert not cache.get(UNAVAILABLE_CACHE_KEY)
