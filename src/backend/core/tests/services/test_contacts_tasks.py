"""Reports of the messages users send, to Contacts."""
# pylint: disable=redefined-outer-name

import json

from django.core.cache import cache
from django.test import override_settings

import pytest
import responses

from core import factories, models
from core.services.contacts.sent_mail import sent_message_people
from core.services.contacts.tasks import MAX_REPORT_RETRIES, report_sent_message_task

pytestmark = pytest.mark.django_db

API = "http://contacts.test/external_api/v1.0"
CHANNEL = {
    "CONTACTS_BASE_URL": "http://contacts.test",
    "CONTACTS_CHANNEL_ID": "channel-id",
    "CONTACTS_CHANNEL_API_KEY": "secret",
}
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
def mailbox():
    """The mailbox the messages are sent from."""
    return factories.MailboxFactory()


@pytest.fixture
def user():
    """The user who sends the messages."""
    return factories.UserFactory(email="agent@brigny.example", sub="agent-sub")


def sent_message(mailbox, user, recipients, **kwargs):
    """A message *user* sent from *mailbox* to *recipients*, (email, name, type)."""
    sender = factories.CorrespondentFactory(
        mailbox=mailbox, email=str(mailbox), name="Mairie de Brigny"
    )
    message = factories.MessageFactory(
        sender=sender, sender_user=user, is_draft=False, is_sender=True, **kwargs
    )
    for email, name, recipient_type in recipients:
        correspondent, _ = models.Correspondent.objects.get_or_create(
            mailbox=mailbox, email=email, defaults={"name": name}
        )
        factories.MessageRecipientFactory(
            message=message, correspondent=correspondent, type=recipient_type
        )
    return message


def test_people_written_to_in_the_open(mailbox, user):
    """To and Cc, each address once and named, never Bcc nor the mailbox."""
    message = sent_message(
        mailbox,
        user,
        [
            ("jean@perso.example", "Jean Dupont", TO),
            ("ana@brigny.example", "", CC),
            ("secret@brigny.example", "Secret", BCC),
            (str(mailbox), "", CC),
        ],
    )

    assert sent_message_people(message) == [
        ("jean@perso.example", "Jean Dupont"),
        ("ana@brigny.example", ""),
    ]


@pytest.mark.parametrize("name", ["jean.dupont", "Jean.Dupont@Perso.example"])
def test_made_up_name_goes_as_none(mailbox, user, name):
    """A name the address already says goes as none, so the real one can follow."""
    message = sent_message(mailbox, user, [("jean.dupont@perso.example", name, TO)])

    assert sent_message_people(message) == [("jean.dupont@perso.example", "")]


def test_people_left_out(mailbox, user):
    """An address Contacts would refuse is left out, the others kept."""
    message = sent_message(
        mailbox,
        user,
        [
            ("unicode@perso.example", "", TO),
            ("jean@perso.example", "Jean", TO),
        ],
    )
    # As Messages may hold it: the non-ASCII local part of an SMTPUTF8
    # address, which Contacts takes for no address.
    correspondents = models.Correspondent.objects.filter(mailbox=mailbox)
    correspondents.filter(email="unicode@perso.example").update(
        email="jéan@perso.example"
    )

    assert sent_message_people(message) == [("jean@perso.example", "Jean")]


@responses.activate
@override_settings(**CHANNEL)
def test_report(mailbox, user):
    """The people written to go to the address book of whoever sent."""
    responses.post(f"{API}/interactions/", status=204)
    message = sent_message(mailbox, user, [("jean@perso.example", "Jean Dupont", TO)])

    report_sent_message_task.apply(args=[str(message.id)])

    request = responses.calls[0].request
    assert json.loads(request.body) == {
        "kind": "email_sent",
        "items": [{"email": "jean@perso.example", "name": "Jean Dupont"}],
        "on_behalf_of": "agent@brigny.example",
        "sub": "agent-sub",
    }


@responses.activate
@override_settings(**CHANNEL)
@pytest.mark.parametrize("case", ["no user", "draft", "only Bcc", "unknown message"])
def test_nothing_to_report(mailbox, user, case):
    """Nothing reaches Contacts without a user who wrote to someone."""
    recipients = [("jean@perso.example", "", BCC if case == "only Bcc" else TO)]
    message = sent_message(
        mailbox,
        None if case == "no user" else user,
        recipients,
    )
    if case == "draft":
        message.is_draft = True
        message.save(update_fields=["is_draft"])
    message_id = (
        "00000000-0000-0000-0000-000000000000"
        if case == "unknown message"
        else str(message.id)
    )

    report_sent_message_task.apply(args=[message_id])

    assert not responses.calls


@responses.activate
@override_settings(**CHANNEL)
def test_report_retried_while_contacts_is_down(mailbox, user):
    """Contacts down, the report is tried again a few times."""
    responses.post(f"{API}/interactions/", status=503)
    message = sent_message(mailbox, user, [("jean@perso.example", "", TO)])

    result = report_sent_message_task.apply(args=[str(message.id)])

    assert len(responses.calls) == 1 + MAX_REPORT_RETRIES
    assert result.failed()


@responses.activate
@override_settings(**CHANNEL)
# 401: a wrong channel key. 403: a user Contacts does not know yet.
@pytest.mark.parametrize("status", [400, 401, 403])
def test_report_refused(mailbox, user, caplog, status):
    """A report Contacts refuses is not tried again."""
    responses.post(f"{API}/interactions/", json={}, status=status)
    message = sent_message(mailbox, user, [("jean@perso.example", "", TO)])

    result = report_sent_message_task.apply(args=[str(message.id)])

    assert len(responses.calls) == 1
    assert result.successful()
    assert f"HTTP {status}" in caplog.text
