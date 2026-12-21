"""What Messages reports to Contacts, from a worker."""

from django.core.exceptions import ValidationError
from django.core.validators import validate_email

from celery.utils.log import get_task_logger

from core import models
from core.mda.addresses import normalize_address
from core.services.contacts.client import (
    MAX_REPORTED_PEOPLE,
    ContactsRefusedError,
    ContactsRequestError,
    ContactsUnavailableError,
    get_reporting_client,
)

from messages.celery_app import app as celery_app

logger = get_task_logger(__name__)

# Contacts may be down for a while: the report waits 1, 5, then 25 minutes.
MAX_REPORT_RETRIES = 3
RETRY_DELAY = 60


def sent_message_people(message):
    """The people *message* was written to, as (address, name) pairs.

    Those in To and Cc, whom the user chose to write to in the open; never
    those in Bcc, nor the mailbox the message was sent from. Each address
    once, under the name the mailbox knows it by, if any. A name made up
    from the address goes as none: Contacts keeps the first name it gets,
    and would never take the real one after it. An address Contacts would
    refuse is left out, so that it does not refuse the others with it.
    """
    sender = normalize_address(message.sender.email)
    people = {}
    recipients = (
        message.recipients.filter(
            type__in=[
                models.MessageRecipientTypeChoices.TO,
                models.MessageRecipientTypeChoices.CC,
            ]
        )
        .select_related("correspondent")
        .order_by("type", "created_at")
    )
    for recipient in recipients:
        email = recipient.correspondent.email
        key = normalize_address(email)
        if key == sender or key in people:
            continue
        try:
            validate_email(email)
        except ValidationError:
            continue
        name = recipient.correspondent.name
        if models.Correspondent.is_name_made_up(name, email):
            name = ""
        people[key] = (email, name)
    return list(people.values())[:MAX_REPORTED_PEOPLE]


@celery_app.task(bind=True, max_retries=MAX_REPORT_RETRIES)
def report_sent_message_task(self, message_id):
    """Tell Contacts who the user who sent *message_id* wrote to.

    Contacts ranks them higher among the suggestions of the user, and keeps
    the addresses the user has no contact for as their other contacts. Only
    a message a user sent is reported, to the address book of that user,
    whatever the mailbox it was sent from.
    """
    message = (
        models.Message.objects.select_related("sender", "sender_user")
        .filter(id=message_id, is_draft=False)
        .first()
    )
    if message is None or message.sender_user is None:
        return
    people = sent_message_people(message)
    if not people:
        return
    try:
        get_reporting_client(message.sender_user).report_sent(people)
    except ContactsRefusedError:
        # The client logged it. Contacts refuses the channel, or does not
        # know the user yet: trying again would not help.
        return
    except ContactsUnavailableError as error:
        raise self.retry(
            exc=error, countdown=RETRY_DELAY * 5**self.request.retries
        ) from None
    except ContactsRequestError as error:
        logger.warning(
            "Contacts refused the report of message %s: HTTP %s",
            message_id,
            error.status_code,
        )
