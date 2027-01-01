"""Give Contacts the history of who the users wrote to.

Contacts learns it from each message a user sends. This command brings what
these reports did not: the messages sent before them, those of the imported
mailboxes, the reports lost while Contacts was down. The addresses go to the
"other contacts" of each user, ranked as if they had been reported.

It keeps no trace of what it did. Contacts takes only what it misses, so an
interrupted run is simply started again, and so is the command after a new
import.

Usage:
    python manage.py backfill_contacts --dry-run      # the volumes, no call
    python manage.py backfill_contacts --user agent@brigny.example
    python manage.py backfill_contacts --limit 10     # the 10 oldest users
    python manage.py backfill_contacts
"""

import time

from django.core.management.base import BaseCommand, CommandError

from core import models
from core.services.contacts import (
    ContactsRefusedError,
    ContactsRequestError,
    ContactsUnavailableError,
    ContactsUnknownUserError,
    is_reporting_enabled,
)
from core.services.contacts.sent_mail import (
    history_calls,
    sent_history,
    sync_other_contacts,
)

# Seconds before each new try for a user, Contacts being down or asking to call
# less. It counts the calls per minute, those of the messages being sent
# included.
RETRY_DELAYS = (10, 60)
# Users in a row past which Contacts is deemed down, or too old to know the
# endpoint, rather than failing on the history of one of them.
MAX_FAILURES_IN_A_ROW = 3


class Command(BaseCommand):
    """Give Contacts the history of who the users wrote to."""

    help = "Give Contacts the history of who the users wrote to."

    def add_arguments(self, parser):
        parser.add_argument("--user", help="Only the users with this email.")
        parser.add_argument(
            "--limit", type=int, help="Only the first users, the oldest accounts first."
        )
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Count what would be sent, without calling Contacts.",
        )

    def handle(self, *args, **options):
        # Contacts needs an email, and the sub to be sure of who it is: an email
        # can pass from one person to another. A user without a sub never logged
        # in: the next run takes them once they have.
        users = (
            models.User.objects.filter(
                is_active=True, sub__isnull=False, email__isnull=False
            )
            .exclude(email="")
            .order_by("created_at", "id")
        )
        if options["user"]:
            users = users.filter(email__iexact=options["user"])
            if not users.exists():
                raise CommandError(
                    "No active user who already logged in has this email."
                )
        users = list(users[: options["limit"]])

        if options["dry_run"]:
            self._count(users)
            return
        if not is_reporting_enabled():
            raise CommandError(
                "Set CONTACTS_BASE_URL, CONTACTS_CHANNEL_ID and "
                "CONTACTS_CHANNEL_API_KEY first."
            )
        self._send(users)

    def _count(self, users):
        """Print what a run would send for *users*."""
        with_history = addresses = dates = calls = 0
        for user in users:
            items = sent_history(user)
            if not items:
                continue
            user_calls = len(list(history_calls(items)))
            self.stdout.write(f"{user.id}: {len(items)} addresses, {user_calls} calls")
            with_history += 1
            addresses += len(items)
            dates += sum(len(item["recent"]) for item in items)
            calls += user_calls
        self.stdout.write(
            self.style.SUCCESS(
                f"{len(users)} users, {with_history} with a history: "
                f"{addresses} addresses and {dates} dates in {calls} calls (dry run)"
            )
        )

    def _send(self, users):
        """Send the history of each of *users*, and print the outcome."""
        sent = addresses = empty = unknown = failed = failures_in_a_row = 0
        stopped = None
        for user in users:
            try:
                count = self._sync(user)
            except ContactsUnknownUserError:
                unknown += 1
                self.stdout.write(f"{user.id}: unknown to Contacts")
            except ContactsRefusedError:
                stopped = "Contacts refuses the channel: check its key and its scopes."
                break
            except (ContactsUnavailableError, ContactsRequestError) as error:
                failed += 1
                failures_in_a_row += 1
                self.stderr.write(f"{user.id}: {error}")
                if failures_in_a_row == MAX_FAILURES_IN_A_ROW:
                    stopped = f"Contacts failed for {failures_in_a_row} users in a row."
                    break
                continue
            else:
                if count:
                    sent += 1
                    addresses += count
                    self.stdout.write(f"{user.id}: {count} addresses")
                else:
                    # Contacts was not called: this says nothing of it.
                    empty += 1
                    continue
            failures_in_a_row = 0

        self.stdout.write(
            f"{len(users)} users: {sent} sent ({addresses} addresses), "
            f"{empty} without a history, {unknown} unknown to Contacts, {failed} failed"
        )
        if stopped:
            raise CommandError(f"{stopped} Run the command again once fixed.")

    @staticmethod
    def _sync(user):
        """Send the history of *user*, trying again when it may help."""
        delays = iter(RETRY_DELAYS)
        refused = False
        while True:
            try:
                return sync_other_contacts(user)
            except ContactsUnknownUserError:
                raise
            except ContactsRefusedError:
                # Contacts also refuses a user who first came during the call.
                if refused:
                    raise
                refused = True
            except ContactsUnavailableError:
                delay = next(delays, None)
                if delay is None:
                    raise
                time.sleep(delay)
