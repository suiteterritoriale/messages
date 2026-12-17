"""Names given to the correspondents of a mailbox: never made up, never replaced."""

from django.urls import reverse

import pytest
from jmap_email import parse_email
from rest_framework.test import APIClient

from core import enums, factories, models
from core.mda.draft import create_draft, update_draft
from core.mda.inbound import deliver_inbound_message


@pytest.fixture(name="mailbox")
def fixture_mailbox():
    """A mailbox of the brigny.example domain."""
    return factories.MailboxFactory(
        local_part="mairie", domain=factories.MailDomainFactory(name="brigny.example")
    )


def _deliver(mailbox, from_header):
    """Deliver a minimal message from *from_header* to *mailbox*."""
    raw = (
        f"From: {from_header}\r\n"
        f"To: {mailbox}\r\n"
        "Subject: Hello\r\n"
        "Message-ID: <names-test@example.com>\r\n"
        "\r\n"
        "Body"
    ).encode()
    assert deliver_inbound_message(str(mailbox), parse_email(raw), raw)


class TestIsNameMadeUp:
    """A name made of the address says nothing."""

    @pytest.mark.parametrize(
        "name",
        [None, "", "  ", "jean.dupont", "Jean.Dupont", "jean.dupont@brigny.example"],
    )
    def test_made_up(self, name):
        """No name, the local part or the address, whatever their case."""
        assert models.Correspondent.is_name_made_up(name, "jean.dupont@brigny.example")

    def test_real(self):
        """Anything else is a name someone chose."""
        assert not models.Correspondent.is_name_made_up(
            "Jean Dupont", "jean.dupont@brigny.example"
        )


@pytest.mark.django_db
class TestAdoptName:
    """A correspondent takes a real name only when it has none."""

    @pytest.mark.parametrize("current", [None, "", "jean.dupont"])
    def test_fills_a_missing_name(self, mailbox, current):
        """No name, or the local part a correspondent used to be given, is filled."""
        correspondent = factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name=current
        )

        assert correspondent.adopt_name(" Jean Dupont ")

        correspondent.refresh_from_db()
        assert correspondent.name == "Jean Dupont"

    def test_keeps_a_real_name(self, mailbox):
        """The name the mailbox knows the correspondent by stays."""
        correspondent = factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="Jean D."
        )

        assert not correspondent.adopt_name("Jean Dupont")

        correspondent.refresh_from_db()
        assert correspondent.name == "Jean D."

    def test_ignores_a_made_up_name(self, mailbox):
        """A name made of the address does not replace no name."""
        correspondent = factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name=None
        )

        assert not correspondent.adopt_name("jean.dupont")

        correspondent.refresh_from_db()
        assert correspondent.name is None


@pytest.mark.django_db
class TestDraftNames:
    """A draft names a new recipient only with a name it was given."""

    def test_unknown_address_gets_no_name(self, mailbox):
        """Neither the sender nor a typed recipient get their local part."""
        draft = create_draft(mailbox, to_emails=["jean.dupont@brigny.example"])

        assert draft.sender.name is None
        assert draft.recipients.get().correspondent.name is None

    def test_recipient_name_given(self, mailbox):
        """The name of the entry a recipient was picked from goes with it."""
        draft = create_draft(
            mailbox,
            to_emails=["jean.dupont@brigny.example"],
            recipient_names={"jean.dupont@brigny.example": "Jean Dupont"},
        )

        assert draft.recipients.get().correspondent.name == "Jean Dupont"

    def test_recipient_name_fills_a_made_up_name(self, mailbox):
        """A correspondent created with its local part as name gets the real one."""
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="jean.dupont"
        )
        draft = create_draft(mailbox)

        update_draft(
            mailbox,
            draft,
            {
                "to": ["jean.dupont@brigny.example"],
                "recipientNames": {"jean.dupont@brigny.example": "Jean Dupont"},
            },
        )

        assert draft.recipients.get().correspondent.name == "Jean Dupont"

    def test_recipient_name_never_replaces_a_real_name(self, mailbox):
        """The name the mailbox already uses stays, also in the headers."""
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="Jean D."
        )

        draft = create_draft(
            mailbox,
            to_emails=["jean.dupont@brigny.example"],
            recipient_names={"jean.dupont@brigny.example": "Jean Dupont"},
        )

        assert draft.recipients.get().correspondent.name == "Jean D."

    def test_sender_keeps_the_mailbox_name(self, mailbox):
        """The mailbox's own correspondent still names the sender."""
        mailbox.set_display_name("Mairie de Brigny")

        draft = create_draft(mailbox)

        assert draft.sender.name == "Mairie de Brigny"

    def test_api_refuses_malformed_names(self, mailbox):
        """Names must come by address: anything else is a bad request."""
        user = factories.UserFactory()
        factories.MailboxAccessFactory(
            mailbox=mailbox, user=user, role=enums.MailboxRoleChoices.EDITOR
        )
        client = APIClient()
        client.force_authenticate(user=user)

        response = client.post(
            reverse("draft-message"),
            {
                "senderId": str(mailbox.id),
                "to": ["jean.dupont@brigny.example"],
                "recipientNames": ["Jean Dupont"],
            },
            format="json",
        )

        assert response.status_code == 400
        assert "recipientNames" in response.json()


@pytest.mark.django_db
class TestInboundNames:
    """A received message names its sender only with the name they sign with."""

    def test_sender_without_name_gets_none(self, mailbox):
        """No display name in From: no name, not the local part."""
        _deliver(mailbox, "jean.dupont@brigny.example")

        sender = models.Message.objects.get().sender
        assert sender.name is None

    def test_sender_name_fills_a_made_up_name(self, mailbox):
        """A correspondent first written to by address gets the name they use."""
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="jean.dupont"
        )

        _deliver(mailbox, "Jean Dupont <jean.dupont@brigny.example>")

        assert models.Message.objects.get().sender.name == "Jean Dupont"

    def test_sender_name_never_replaces_a_real_name(self, mailbox):
        """A message cannot rename a correspondent the mailbox knows."""
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="Jean D."
        )

        _deliver(mailbox, "Someone Else <jean.dupont@brigny.example>")

        assert models.Message.objects.get().sender.name == "Jean D."

    def test_mailbox_own_address_is_never_renamed(self, mailbox):
        """Anyone can write from the mailbox's address: its name stays out."""
        own = factories.CorrespondentFactory(
            mailbox=mailbox, email=str(mailbox), name=None
        )

        _deliver(mailbox, f"Support Banque <{mailbox}>")

        own.refresh_from_db()
        assert own.name is None

    def test_thread_lists_an_unnamed_sender_by_local_part(self, mailbox):
        """The thread list keeps a short name for a sender without one."""
        _deliver(mailbox, "jean.dupont@brigny.example")

        assert models.Thread.objects.get().sender_names == ["jean.dupont"]
