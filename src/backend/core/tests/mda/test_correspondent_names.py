"""Names given to the correspondents of a mailbox: never made up, never replaced."""

from unittest.mock import patch

from django.urls import reverse

import pytest
from jmap_email import parse_email
from rest_framework.test import APIClient

from core import enums, factories, models
from core.mda.draft import create_draft, update_draft
from core.mda.inbound import deliver_inbound_message
from core.mda.inbound_auth import VERDICT_FORGED, VERDICT_UNVERIFIED
from core.mda.inbound_create import _create_message_from_inbound


@pytest.fixture(name="mailbox")
def fixture_mailbox():
    """A mailbox of the brigny.example domain."""
    return factories.MailboxFactory(
        local_part="mairie", domain=factories.MailDomainFactory(name="brigny.example")
    )


@pytest.fixture(name="proven")
def fixture_proven():
    """The sender-auth checks prove the From address of every message."""
    with patch("core.mda.inbound_pipeline.from_is_authenticated", return_value=True):
        yield


def _raw(from_header, mailbox):
    """A minimal message from *from_header* to *mailbox*."""
    return (
        f"From: {from_header}\r\n"
        f"To: {mailbox}\r\n"
        "Subject: Hello\r\n"
        "Message-ID: <names-test@example.com>\r\n"
        "\r\n"
        "Body"
    ).encode()


def _deliver(mailbox, from_header):
    """Deliver a minimal message from *from_header* to *mailbox*."""
    raw = _raw(from_header, mailbox)
    assert deliver_inbound_message(str(mailbox), parse_email(raw), raw)


class TestIsNameMadeUp:
    """A name made of the address says nothing."""

    @pytest.mark.parametrize(
        ("name", "email"),
        [
            (None, "jean.dupont@brigny.example"),
            ("", "jean.dupont@brigny.example"),
            ("  ", "jean.dupont@brigny.example"),
            ("jean.dupont", "jean.dupont@brigny.example"),
            ("Jean.Dupont@Brigny.example", "jean.dupont@brigny.example"),
            ("jean-pierre", "jean-pierre@brigny.example"),
        ],
    )
    def test_made_up(self, name, email):
        """No name, the address in any case, or its local part as written."""
        assert models.Correspondent.is_name_made_up(name, email)

    @pytest.mark.parametrize(
        ("name", "email"),
        [
            ("Jean Dupont", "jean.dupont@brigny.example"),
            ("Jean.Dupont", "jean.dupont@brigny.example"),
            ("Jean-Pierre", "jean-pierre@brigny.example"),
            ("accueil", "accueil@brigny.example"),
            ("Accueil", "accueil@brigny.example"),
            ("hélène", "hélène@brigny.example"),
        ],
    )
    def test_real(self, name, email):
        """A name in another case than the address, or a single word, was chosen."""
        assert not models.Correspondent.is_name_made_up(name, email)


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

    @pytest.mark.parametrize(
        "email", ["mairie@brigny.example", "Mairie@BRIGNY.example"]
    )
    def test_never_names_the_mailbox_own_address(self, mailbox, email):
        """Its name goes in the From of the mailbox: only its display name."""
        own = factories.CorrespondentFactory(mailbox=mailbox, email=email, name=None)

        assert not own.adopt_name("Jean Dupont")

        own.refresh_from_db()
        assert own.name is None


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

    @pytest.mark.parametrize("name", ["jean.dupont@brigny.example", "jean.dupont"])
    def test_made_up_recipient_name_names_no_one(self, mailbox, name):
        """A name the address already says leaves the new recipient unnamed."""
        draft = create_draft(
            mailbox,
            to_emails=["jean.dupont@brigny.example"],
            recipient_names={"jean.dupont@brigny.example": name},
        )

        assert draft.recipients.get().correspondent.name is None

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

    def test_recipient_name_never_names_the_mailbox(self, mailbox):
        """A name given for the mailbox's own address does not name its sender."""
        draft = create_draft(mailbox)

        update_draft(
            mailbox,
            draft,
            {"to": [str(mailbox)], "recipientNames": {str(mailbox): "Jean Dupont"}},
        )

        draft.refresh_from_db()
        assert draft.sender.name is None
        assert draft.recipients.get().correspondent.name is None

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

    @pytest.mark.usefixtures("proven")
    def test_sender_name_fills_a_made_up_name(self, mailbox):
        """A correspondent first written to by address gets the name they use."""
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="jean.dupont"
        )

        _deliver(mailbox, "Jean Dupont <jean.dupont@brigny.example>")

        assert models.Message.objects.get().sender.name == "Jean Dupont"

    @pytest.mark.parametrize("verdict", [None, VERDICT_UNVERIFIED, VERDICT_FORGED])
    def test_unproven_sender_names_no_one(self, mailbox, verdict):
        """A From the checks do not prove may be forged: its name is not taken.

        Not even without a verdict, which a signature of another domain gets
        when the From domain publishes no DMARC policy.
        """
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="jean.dupont"
        )

        with (
            patch(
                "core.mda.inbound_pipeline.check_inbound_authentication",
                return_value=verdict,
            ),
            patch(
                "core.mda.inbound_pipeline.from_is_authenticated", return_value=False
            ),
        ):
            _deliver(mailbox, "Support DSI <jean.dupont@brigny.example>")

        assert models.Message.objects.get().sender.name == "jean.dupont"

    def test_spam_names_no_one(self, mailbox):
        """A spam does not name its sender, even from a proven address."""
        correspondent = factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="jean.dupont"
        )
        raw = _raw("Support DSI <jean.dupont@brigny.example>", mailbox)

        assert _create_message_from_inbound(
            recipient_email=str(mailbox),
            parsed_email=parse_email(raw),
            raw_data=raw,
            mailbox=mailbox,
            is_spam=True,
            sender_authenticated=True,
        )

        correspondent.refresh_from_db()
        assert correspondent.name == "jean.dupont"

    @pytest.mark.parametrize(
        ("kwargs", "named"),
        [
            ({"is_spam": True}, False),
            ({"postmark": {"auth": VERDICT_FORGED}}, False),
            # The folder of an imported message.
            ({"is_import": True, "imap_labels": ["Spam"]}, False),
            ({"is_import": True, "imap_labels": ["INBOX"]}, True),
            ({"postmark": {"auth": VERDICT_UNVERIFIED}}, True),
            ({}, True),
        ],
    )
    def test_spam_or_forged_names_no_new_correspondent(self, mailbox, kwargs, named):
        """Neither its sender nor its recipients, whose names it chose too."""
        raw = _raw("Support Banque <jean.dupont@brigny.example>", mailbox).replace(
            b"Subject:", b"Cc: Votre Banque <partner@example.com>\r\nSubject:"
        )

        message = _create_message_from_inbound(
            recipient_email=str(mailbox),
            parsed_email=parse_email(raw),
            raw_data=raw,
            mailbox=mailbox,
            **kwargs,
        )

        partner = models.Correspondent.objects.get(email="partner@example.com")
        assert (message.sender.name, partner.name) == (
            ("Support Banque", "Votre Banque") if named else (None, None)
        )

    @pytest.mark.usefixtures("proven")
    def test_proven_sender_is_named_after_a_spam(self, mailbox):
        """A spam sent from their address does not keep their name out."""
        raw = _raw("Support Banque <jean.dupont@brigny.example>", mailbox).replace(
            b"names-test@", b"spam@"
        )
        assert _create_message_from_inbound(
            recipient_email=str(mailbox),
            parsed_email=parse_email(raw),
            raw_data=raw,
            mailbox=mailbox,
            is_spam=True,
        )

        _deliver(mailbox, "Jean Dupont <jean.dupont@brigny.example>")

        sender = models.Correspondent.objects.get(email="jean.dupont@brigny.example")
        assert sender.name == "Jean Dupont"

    def test_spam_without_a_single_from_keeps_the_placeholder_name(self, mailbox):
        """The name of the placeholder sender is ours, not the message's."""
        raw = _raw("a@example.com, b@example.com", mailbox)

        message = _create_message_from_inbound(
            recipient_email=str(mailbox),
            parsed_email=parse_email(raw),
            raw_data=raw,
            mailbox=mailbox,
            is_spam=True,
        )

        assert message.sender.name == "Unknown Sender"

    @pytest.mark.usefixtures("proven")
    def test_sender_name_never_replaces_a_real_name(self, mailbox):
        """A message cannot rename a correspondent the mailbox knows."""
        factories.CorrespondentFactory(
            mailbox=mailbox, email="jean.dupont@brigny.example", name="Jean D."
        )

        _deliver(mailbox, "Someone Else <jean.dupont@brigny.example>")

        assert models.Message.objects.get().sender.name == "Jean D."

    @pytest.mark.usefixtures("proven")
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
