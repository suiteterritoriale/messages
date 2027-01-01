"""Who the users write to, for the address book Contacts keeps for them.

A message a user sends is reported as it goes (see ``tasks``). The history
covers what these reports did not: the messages sent before them, those of an
imported mailbox, the reports lost while Contacts was down.
"""

import datetime
from dataclasses import dataclass, field
from itertools import groupby
from operator import attrgetter

from django.core.exceptions import ValidationError
from django.core.validators import validate_email
from django.db.models import Q
from django.utils import timezone

from core import enums, models
from core.mda.addresses import normalize_address, split_address
from core.services.contacts.client import (
    HISTORY_TIMEOUT,
    MAX_HISTORY_ADDRESSES,
    MAX_HISTORY_DATES,
    MAX_REPORTED_PEOPLE,
    get_reporting_client,
)

# Those the user chose to write to in the open, never those in Bcc.
VISIBLE_TYPES = (
    models.MessageRecipientTypeChoices.TO,
    models.MessageRecipientTypeChoices.CC,
)
# The messages whose date is sent. In Contacts, a message loses half of its
# weight every 30 days by default: an older one weighs nothing.
RECENT = datetime.timedelta(days=365)
# How long a message sent from Messages is left to its own report, which would
# count it a second time after the history. The last retry comes after 31 min.
REPORT_DELAY = datetime.timedelta(hours=1)
# Automatic replies came with v0.5.0. Without a user nor a channel, nothing
# tells them from the messages imported before imports had a channel.
AUTO_REPLIES_SINCE = datetime.datetime(2026, 3, 16, tzinfo=datetime.UTC)


def _people(recipients, own_addresses):
    """The people among *recipients*, (address, name) pairs, by normalized address.

    Each address once, without *own_addresses*. A name made up from the
    address goes as none: Contacts keeps the first name it gets, and would
    never take the real one after it. An address Contacts would refuse is left
    out, so that it does not refuse the others with it.
    """
    people = {}
    for email, name in recipients:
        key = normalize_address(email)
        if key in own_addresses or key in people:
            continue
        try:
            validate_email(email)
        except ValidationError:
            continue
        made_up = models.Correspondent.is_name_made_up(name, email)
        people[key] = (email, "" if made_up else name)
    return people


def sent_message_people(message):
    """The people *message* was written to, as (address, name) pairs.

    Never the mailbox the message was sent from.
    """
    recipients = (
        message.recipients.filter(type__in=VISIBLE_TYPES)
        .order_by("type", "created_at")
        .values_list("correspondent__email", "correspondent__name")
    )
    people = _people(recipients, {normalize_address(message.sender.email)})
    return list(people.values())[:MAX_REPORTED_PEOPLE]


def _own_mailbox(user):
    """The mailbox holding the address of *user*, if they have access to it."""
    parts = split_address(normalize_address(user.email))
    if parts is None:
        return None
    local_part, domain = parts
    return models.Mailbox.objects.filter(
        local_part=local_part, domain__name=domain, accesses__user=user
    ).first()


def _sent_messages(user, now):
    """The messages *user* sent, as querysets with no message in common.

    Two querysets, each following an index, where a single condition would
    scan the whole table.
    """
    # A spam may pretend to come from the mailbox: once imported, it passes
    # for a message the mailbox sent.
    sent = models.Message.objects.filter(is_sender=True, is_draft=False, is_spam=False)
    yield sent.filter(sender_user=user, created_at__lt=now - REPORT_DELAY)

    # An imported message does not tell who sent it. In the mailbox that holds
    # the address of the user, it was them. In a shared one, nobody knows.
    if mailbox := _own_mailbox(user):
        yield sent.filter(sender_user=None, sender__mailbox=mailbox).filter(
            Q(channel__type=enums.ChannelTypes.IMPORT)
            | Q(channel=None, created_at__lt=AUTO_REPLIES_SINCE)
        )


@dataclass
class _History:
    """What the user sent to one address."""

    email: str
    name: str
    last_at: datetime.datetime
    count: int = 0
    # The date of each recent message, and how many people it was written to.
    recent: list[tuple[datetime.datetime, int]] = field(default_factory=list)

    def as_item(self):
        """The item of a call to Contacts."""
        latest = sorted(self.recent, reverse=True)[:MAX_HISTORY_DATES]
        return {
            "email": self.email,
            "name": self.name,
            "count": self.count,
            "last_at": self.last_at.isoformat(timespec="seconds"),
            "recent": [
                {"at": at.isoformat(timespec="seconds"), "people": people}
                for at, people in latest
            ],
        }


def sent_history(user):
    """The whole history of *user* with each address they wrote to.

    One item per address, as Contacts takes them, whatever mailboxes the user
    wrote from. Contacts keeps the higher of its values and these: a part of
    the history would be taken for a lower score. An address hidden from the
    suggestions of a mailbox is left out of what was sent from it.

    The addresses of one person add up in Contacts only within a call: the
    items are sorted by name, for these addresses to go together.
    """
    now = timezone.now()
    histories = {}
    for messages in _sent_messages(user, now):
        rows = (
            models.MessageRecipient.objects.filter(
                message__in=messages, type__in=VISIBLE_TYPES
            )
            .order_by("-message__created_at", "message_id", "type", "created_at")
            .values_list(
                "message_id",
                # Not ``sent_at``, which each delivery attempt moves.
                "message__created_at",
                "message__sender__email",
                "correspondent__email",
                "correspondent__name",
                "correspondent__is_suggested",
                named=True,
            )
        )
        for _id, group in groupby(rows.iterator(), key=attrgetter("message_id")):
            recipients = list(group)
            sent_at = recipients[0].message__created_at
            people = _people(
                [
                    (row.correspondent__email, row.correspondent__name)
                    for row in recipients
                ],
                {
                    normalize_address(recipients[0].message__sender__email),
                    normalize_address(user.email),
                },
            )
            hidden = {
                normalize_address(row.correspondent__email)
                for row in recipients
                if not row.correspondent__is_suggested
            }
            for key, (email, name) in people.items():
                if key in hidden:
                    continue
                history = histories.setdefault(key, _History(email, name, sent_at))
                history.name = history.name or name
                history.last_at = max(history.last_at, sent_at)
                history.count += 1
                if sent_at > now - RECENT:
                    history.recent.append((sent_at, len(people)))
    return [
        history.as_item()
        for _key, history in sorted(
            histories.items(), key=lambda pair: (pair[1].name.casefold(), pair[0])
        )
    ]


def history_calls(items):
    """Split *items* into lists that each fit in one call to Contacts."""
    call, dates = [], 0
    for item in items:
        if call and (
            len(call) == MAX_HISTORY_ADDRESSES
            or dates + len(item["recent"]) > MAX_HISTORY_DATES
        ):
            yield call
            call, dates = [], 0
        call.append(item)
        dates += len(item["recent"])
    if call:
        yield call


def sync_other_contacts(user):
    """Give Contacts the whole history of *user*, and return how many addresses.

    It can be done again at any time: Contacts only takes what it misses. The
    calls go one after the other, Contacts taking one at a time for a user.
    Their failures are left to the caller, and do not make Contacts be left
    alone: the recipient field of everyone would lose its suggestions.
    """
    items = sent_history(user)
    client = get_reporting_client(user, timeout=HISTORY_TIMEOUT, breaker=False)
    for call in history_calls(items):
        client.report_history(call)
    return len(items)
