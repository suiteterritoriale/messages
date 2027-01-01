"""Model fields."""

from encrypted_fields import fields as encrypted_fields


class _ThreadSafeEncryptedMixin:
    """Decrypt what comes from the database, and nothing else.

    The library does both in ``to_python``. Its ``clean`` turns the decryption
    off with a flag on the field, which all threads share: a row loaded by
    another thread at that time keeps its encrypted value.
    """

    def from_db_value(self, value, _expression, _connection):
        """Decrypt a value read from the database."""
        return super().to_python(value)

    def to_python(self, value):
        """Return the value of a form or of a model instance as it is."""
        return value

    def clean(self, value, model_instance):
        """Validate without the flag of the library."""
        # pylint: disable-next=bad-super-call
        return super(encrypted_fields.EncryptedFieldMixin, self).clean(
            value, model_instance
        )

    def deconstruct(self):
        """Keep the class that the migrations already name."""
        name, _path, args, kwargs = super().deconstruct()
        return name, f"encrypted_fields.fields.{type(self).__name__}", args, kwargs


class EncryptedJSONField(
    _ThreadSafeEncryptedMixin, encrypted_fields.EncryptedJSONField
):
    """JSON whose values are encrypted in the database."""


class EncryptedTextField(
    _ThreadSafeEncryptedMixin, encrypted_fields.EncryptedTextField
):
    """Text encrypted in the database."""
