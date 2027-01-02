"""Model fields encrypted in the database.

They keep the format of django-fernet-encrypted-fields, which they replace.
To change the keys, see "Changing the encryption keys" in docs/self-hosting.md.

What an encrypted field cannot do:

- be searched, sorted or unique: the same value is stored differently each time
- store an SQL expression such as ``F()``: it is refused

Encrypting a field that exists
------------------------------

Changing its class is not enough: the rows stay in clear, and are then
unreadable. Copy them to a new column, in one migration::

    def encrypt(apps, schema_editor):
        rows = apps.get_model("core", "Thing").objects
        for pk, secret in rows.values_list("pk", "secret").iterator():
            rows.filter(pk=pk).update(encrypted_secret=secret)

    operations = [
        migrations.AddField(
            "thing", "encrypted_secret", core.fields.EncryptedTextField(null=True)
        ),
        migrations.RunPython(encrypt),
        migrations.RemoveField("thing", "secret"),
        migrations.RenameField("thing", "encrypted_secret", "secret"),
        migrations.AlterField("thing", "secret", core.fields.EncryptedTextField()),
    ]

1. In the model, change the class of the field, and remove its ``unique`` and
   ``db_index``. Look for the queries that filter or sort on it. With
   ``EncryptedJSONStringValuesField``, look for the code that reads numbers,
   booleans or nulls: they become strings.
2. Write the migration, with the same options as the model in ``AlterField``.
   ``makemigrations --check`` must then find nothing to change.
3. Back up the database: the migration cannot be reversed.
4. Stop the web and worker processes, migrate, and start the new version. The
   previous one would show the encrypted text, and save secrets in clear.
5. Run ``VACUUM FULL`` on the table, which locks it: until then, its files still
   hold the clear values. Older backups and WAL archives keep them: if others
   can read those, replace the secrets.
"""

import base64
import json
import logging
from functools import lru_cache

from django.conf import settings
from django.core.exceptions import FieldError, ImproperlyConfigured
from django.db import models
from django.db.models.functions import Cast

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

logger = logging.getLogger(__name__)


# TODO: replace this module with lasuite.encrypted_fields, once django-lasuite
# is upgraded to a version that has it. EncryptedTextField and
# EncryptedJSONStringValuesField keep their names and their format. Its
# UnreadableValue is true, and using it raises an error. Before switching:
# - ChannelApiKeyAuthentication must refuse a channel whose settings are
#   unreadable, and get_imap_username() return None for it. Both rely on
#   ``encrypted_settings or {}``, and would answer with a server error.
# - Keep the tests of these fields, and update those that expect an
#   UnreadableValue to be false, core.fields as the path of the classes, or a
#   search to find nothing instead of raising a FieldError.
# - Remove our reencrypt_fields command: lasuite.encrypted_fields has its own.
class UnreadableValue(str):
    """What the database holds when no key decrypts it.

    It is saved back as it is, to be readable again once the right key is set.
    It is false, so that its readers see no secret rather than this text.
    """

    def __bool__(self):
        return False


def _derive_key(secret_key: str, salt: str) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(), length=32, salt=salt.encode(), iterations=100_000
    )
    return base64.urlsafe_b64encode(kdf.derive(secret_key.encode()))


# Two: all the keys, and the current ones alone.
@lru_cache(maxsize=2)
def _build_fernet(secret_keys: tuple[str, ...], salts: tuple[str, ...]) -> MultiFernet:
    return MultiFernet(
        [
            Fernet(_derive_key(secret_key, salt))
            for secret_key in secret_keys
            for salt in salts
        ]
    )


def _get_fernet(current_only=False) -> MultiFernet:
    """It encrypts with the current keys, and decrypts with the previous ones too."""
    # Raised here, where no local variable holds a key: Sentry sends them.
    if not settings.SALT_KEY:
        raise ImproperlyConfigured("SALT_KEY is required to encrypt model fields.")
    if current_only:
        return _build_fernet((settings.SECRET_KEY,), tuple(settings.SALT_KEY[:1]))
    return _build_fernet(
        (settings.SECRET_KEY, *settings.SECRET_KEY_FALLBACKS),
        tuple(settings.SALT_KEY),
    )


def _encrypt(value) -> str:
    return _get_fernet().encrypt(str(value).encode()).decode()


def _decrypt(value) -> str:
    return _get_fernet().decrypt(str(value).encode()).decode()


def _rotate(value) -> str:
    """Encrypt with the current keys what the previous ones encrypted."""
    token = str(value).encode()
    try:
        _get_fernet(current_only=True).decrypt(token)
    except InvalidToken:
        return _get_fernet().rotate(token).decode()
    return value


def _is_encrypted(expression) -> bool:
    """Tell if all that an SQL expression can store is encrypted by a field."""
    if isinstance(expression, models.Value):
        return expression.value is None or isinstance(
            expression.output_field, EncryptedFieldMixin
        )
    # bulk_update() sends its values in these.
    if isinstance(expression, models.When):
        return _is_encrypted(expression.result)
    if isinstance(expression, (models.Case, Cast)):
        return all(map(_is_encrypted, expression.get_source_expressions()))
    return False


class EncryptedFieldMixin:
    """All threads share the field object: keep no state on it."""

    def _read(self, value):
        raise NotImplementedError

    def rotate(self, stored: str) -> str | None:
        """Encrypt what the database holds with the current keys.

        None if it already is. Raises InvalidToken if no key decrypts it.
        """
        raise NotImplementedError

    def get_db_prep_save(self, value, connection):
        """Refuse the SQL expressions, which Django stores without encryption."""
        if hasattr(value, "as_sql") and not _is_encrypted(value):
            # The expression can hold a secret: keep it out of the message.
            raise FieldError(f"{self} cannot store an SQL expression: give a value.")
        return super().get_db_prep_save(value, connection)  # pylint: disable=no-member

    def from_db_value(self, value, _expression, _connection):
        """Decrypt a value read from the database."""
        if value is None:
            return None
        try:
            return self._read(value)
        except (InvalidToken, UnicodeDecodeError):
            logger.error(
                "Cannot decrypt a value of %s: check SALT_KEY and DJANGO_SECRET_KEY",
                self,
            )
            return UnreadableValue(value)

    def value_to_string(self, obj):
        """Return the value for a dump, which holds it in clear."""
        if isinstance(self.value_from_object(obj), UnreadableValue):
            # Loading the dump would encrypt it again.
            raise ValueError(f"Cannot dump a value of {self} that is not decrypted.")
        return super().value_to_string(obj)  # pylint: disable=no-member


class EncryptedTextField(EncryptedFieldMixin, models.TextField):
    """Text encrypted in the database."""

    def _read(self, value):
        return _decrypt(value)

    def rotate(self, stored):
        rotated = _rotate(stored)
        return None if rotated == stored else rotated

    def get_prep_value(self, value):
        """Encrypt the text to store."""
        value = super().get_prep_value(value)  # pylint: disable=no-member
        if value is None:
            return None
        if isinstance(value, UnreadableValue):
            return str(value)
        return _encrypt(value)


class EncryptedJSONStringValuesField(EncryptedFieldMixin, models.JSONField):
    """JSON with its values encrypted in the database, but not its keys.

    Values are encrypted as strings: 1 is read back as "1", False as "False".
    It is the EncryptedJSONField of django-fernet-encrypted-fields.
    """

    def _map(self, function, value):
        if isinstance(value, dict):
            return {key: self._map(function, item) for key, item in value.items()}
        if isinstance(value, list):
            return [self._map(function, item) for item in value]
        return function(value)

    def _read(self, value):
        return self._map(
            lambda item: None if item is None else _decrypt(item), json.loads(value)
        )

    def rotate(self, stored):
        document = json.loads(stored)
        rotated = self._map(
            lambda item: None if item is None else _rotate(item), document
        )
        return None if rotated == document else json.dumps(rotated)

    def get_prep_value(self, value):
        """Encrypt the values to store."""
        if isinstance(value, UnreadableValue):
            return json.loads(value)
        value = super().get_prep_value(value)  # pylint: disable=no-member
        return self._map(_encrypt, value)
