"""Tests of the encrypted model fields."""

from unittest import mock

from django.db import connection
from django.db.models import Field

import pytest
from encrypted_fields import fields as encrypted_fields

from core import factories, models

pytestmark = pytest.mark.django_db


def _raw(instance, column):
    """Return what the database holds."""
    with connection.cursor() as cursor:
        cursor.execute(
            f'SELECT "{column}"::text FROM "{instance._meta.db_table}" WHERE id = %s',
            [instance.pk],
        )
        return cursor.fetchone()[0]


def _dkim_key(**kwargs):
    return models.DKIMKey.objects.create(
        selector="s",
        public_key="p",
        key_size=2048,
        domain=factories.MailDomainFactory(),
        **kwargs,
    )


@pytest.mark.parametrize(
    "create,name,value",
    [
        (factories.ChannelFactory, "encrypted_settings", {"secret": "s3cret"}),
        (_dkim_key, "private_key", "s3cret"),
    ],
)
def test_row_read_during_the_validation_of_another(create, name, value):
    """A row loaded while another thread validates one is decrypted, and saving
    it does not encrypt its value again."""
    instance = create(**{name: value})
    model = type(instance)
    assert "s3cret" not in _raw(instance, name)

    read = []
    validate = Field.run_validators

    def load_meanwhile(field, cleaned):
        if field.name == name and not read:
            read.append(model.objects.get(pk=instance.pk))
        return validate(field, cleaned)

    with mock.patch.object(Field, "run_validators", load_meanwhile):
        instance.save()

    assert getattr(read[0], name) == value
    read[0].save()
    assert getattr(model.objects.get(pk=instance.pk), name) == value


@pytest.mark.parametrize(
    "model,name",
    [(models.Channel, "encrypted_settings"), (models.DKIMKey, "private_key")],
)
def test_reads_and_writes_the_values_of_the_library(model, name):
    """Rows written before our fields are readable, and the migrations do not
    change."""
    field = model._meta.get_field(name)
    library = getattr(encrypted_fields, type(field).__name__)()
    value = {"a": ["1", {"b": "é"}]} if name == "encrypted_settings" else "é"

    assert field.from_db_value(library.get_prep_value(value), None, None) == value
    assert library.from_db_value(field.get_prep_value(value), None, None) == value
    assert field.deconstruct()[1] == f"encrypted_fields.fields.{type(field).__name__}"
