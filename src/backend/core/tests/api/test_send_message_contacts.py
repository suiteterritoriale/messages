"""Sending a message reports who the user wrote to, to Contacts."""

from unittest.mock import patch

from django.test import override_settings
from django.urls import reverse

import pytest
from rest_framework import status
from rest_framework.test import APIClient

from core import enums, factories

pytestmark = pytest.mark.django_db

CHANNEL = {
    "CONTACTS_BASE_URL": "http://contacts.test",
    "CONTACTS_CHANNEL_ID": "channel-id",
    "CONTACTS_CHANNEL_API_KEY": "secret",
}


def send_draft(django_capture_on_commit_callbacks):
    """Send a draft as a user who may; the report task that would be queued."""
    user = factories.UserFactory()
    mailbox = factories.MailboxFactory()
    factories.MailboxAccessFactory(
        mailbox=mailbox, user=user, role=enums.MailboxRoleChoices.SENDER
    )
    thread = factories.ThreadFactory()
    factories.ThreadAccessFactory(
        mailbox=mailbox, thread=thread, role=enums.ThreadAccessRoleChoices.EDITOR
    )
    draft = factories.MessageFactory(
        thread=thread,
        sender=factories.CorrespondentFactory(mailbox=mailbox, email=str(mailbox)),
        is_draft=True,
    )
    client = APIClient()
    client.force_authenticate(user=user)
    with (
        patch("core.api.viewsets.send.send_message_task"),
        patch("core.api.viewsets.send.report_sent_message_task") as report_task,
        django_capture_on_commit_callbacks(execute=True),
    ):
        response = client.post(
            reverse("send-message"),
            {
                "messageId": str(draft.id),
                "senderId": str(mailbox.id),
                "textBody": "Hello",
            },
        )
    assert response.status_code == status.HTTP_200_OK
    return draft, report_task


@override_settings(**CHANNEL)
def test_send_reports_the_message(django_capture_on_commit_callbacks):
    """Once sent, the message is reported, from a worker."""
    draft, report_task = send_draft(django_capture_on_commit_callbacks)

    report_task.delay.assert_called_once_with(str(draft.id))


@override_settings(**{**CHANNEL, "CONTACTS_CHANNEL_API_KEY": None})
def test_send_reports_nothing_without_a_channel(django_capture_on_commit_callbacks):
    """Without a channel, nothing is reported."""
    _draft, report_task = send_draft(django_capture_on_commit_callbacks)

    report_task.delay.assert_not_called()
