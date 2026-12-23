"""What Messages reports to Contacts, from a worker."""

from celery.utils.log import get_task_logger

from core import models
from core.services.contacts.client import (
    ContactsRefusedError,
    ContactsRequestError,
    ContactsUnavailableError,
    get_reporting_client,
)
from core.services.contacts.sent_mail import sent_message_people

from messages.celery_app import app as celery_app

logger = get_task_logger(__name__)

# Contacts may be down for a while: the report waits 1, 5, then 25 minutes.
MAX_REPORT_RETRIES = 3
RETRY_DELAY = 60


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
