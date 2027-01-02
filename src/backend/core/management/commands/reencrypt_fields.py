"""Encrypt the encrypted model fields again, with the current keys.

Run it after changing ``DJANGO_SECRET_KEY`` or ``SALT_KEY``, before removing the
previous one: see "Changing the encryption keys" in docs/self-hosting.md.

It can run while the app does, and be stopped and run again: a value that uses
the current keys is skipped, and one saved meanwhile is not overwritten.

It fails if no key decrypts a value, and leaves that value as it is.
"""

from django.apps import apps
from django.core.management.base import BaseCommand, CommandError
from django.db.models import TextField
from django.db.models.functions import Cast

from cryptography.fernet import InvalidToken

from core.fields import EncryptedFieldMixin, UnreadableValue

_MAX_IDS = 20


def _encrypted_fields():
    for model in apps.get_models():
        for field in model._meta.local_concrete_fields:  # noqa: SLF001
            if isinstance(field, EncryptedFieldMixin):
                yield model, field


class Command(BaseCommand):
    """Encrypt the encrypted model fields again, with the current keys."""

    help = "Encrypt with the current keys what the previous ones encrypted."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dry-run",
            action="store_true",
            help="Count the values that still need a previous key, without writing.",
        )

    def handle(self, *args, **options):
        unreadable = 0
        for model, field in _encrypted_fields():
            unreadable += self._process(model, field, options["dry_run"])
        if unreadable:
            raise CommandError(
                f"No key decrypts {unreadable} value(s), left as they are. "
                "Do not remove a key before you know why."
            )

    def _process(self, model, field, dry_run):
        """Process one column, and return how many values no key decrypts."""
        # The manager that leaves no row out.
        manager = model._base_manager  # noqa: SLF001 # pylint: disable=protected-access
        rows = manager.annotate(stored_text=Cast(field.name, TextField()))
        total, previous, unreadable = 0, 0, []
        for pk, stored in rows.values_list("pk", "stored_text").iterator():
            if stored is None:
                continue
            total += 1
            try:
                rotated = field.rotate(stored)
            except InvalidToken:
                unreadable.append(str(pk))
                continue
            if rotated is None:
                continue
            if dry_run:
                previous += 1
            else:
                # An UnreadableValue is written as it is.
                previous += rows.filter(pk=pk, stored_text=stored).update(
                    **{field.name: UnreadableValue(rotated)}
                )

        action = "to encrypt again" if dry_run else "encrypted again"
        self.stdout.write(
            f"{field}: {total} value(s), {previous} {action}, "
            f"{len(unreadable)} unreadable"
        )
        if unreadable:
            more = ", ..." if len(unreadable) > _MAX_IDS else ""
            self.stdout.write(f"  unreadable: {', '.join(unreadable[:_MAX_IDS])}{more}")
        return len(unreadable)
