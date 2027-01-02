"""Tests of the encrypted model fields."""

# pylint: disable=missing-function-docstring,no-value-for-parameter

import base64
import copy
import hashlib
import json
import pickle
import threading
from concurrent.futures import ThreadPoolExecutor
from io import StringIO
from unittest import mock

from django.apps import apps
from django.core import serializers
from django.core.exceptions import (
    FieldError,
    ImproperlyConfigured,
    ValidationError,
)
from django.core.management import CommandError, call_command
from django.db import connection, transaction
from django.db.models import (
    Case,
    F,
    Field,
    JSONField,
    Model,
    TextField,
    Value,
    When,
)
from django.db.models.expressions import RawSQL
from django.db.models.functions import Cast, Lower

import pytest
from cryptography.fernet import Fernet

from core import enums, factories, models
from core.fields import (
    EncryptedJSONStringValuesField,
    EncryptedTextField,
    UnreadableValue,
    _build_fernet,
    _get_fernet,
)
from core.mda.dispatch_webhooks import _deliver_signed_webhook
from core.mda.inbound_pipeline import Decision
from core.mda.signing import DKIMSigningError, sign_message_dkim
from core.services.calendar.service import CalDAVService
from core.services.importer.channel import create_import_channel
from core.services.importer.tasks import run_import_task

from messages.settings import Base

pytestmark = pytest.mark.django_db

# Written by django-fernet-encrypted-fields 0.4.0.
LIBRARY_SECRET_KEY = "library-secret"
LIBRARY_SALT = "library-salt"
LIBRARY_TEXT = (
    "gAAAAABrOB7WtWz7XPM9Xfi-3qu1KPYrA2iaGyiPkrRDGlFbwsQqW4n7Qfy-Sc2sg6jRTQI1Dx1NCd"
    "61u8m7Obe0fYso0W7JPg=="
)
LIBRARY_JSON = {
    "a": [
        "gAAAAABrOB7W4ZkoianojaRUipUOigsUwvKPOH1PrhkIdDQdVW_q0xPw37-6S_BTf2UuSJWAna5s"
        "tQaav7SCWoXLk7pO23xAVQ==",
        {
            "b": "gAAAAABrOB7WimsdMA52ziyPGBnhXbtFsGOYRrC7jvrjoWPV553N5QoFLHj7nhyBdeLJ"
            "YsK-FwFuxlqDH7Ro1pDSUVjWlMLy2g=="
        },
    ],
    "on": "gAAAAABrOB7Ws3CQVroR7Sev2V9YwZFcL9dj2yt6pcJCSGDel21yLHAOXLPTzzn44Vw6F5Oso"
    "xHVHj9vLs4TRI3GknxvHNm28w==",
    "d": {},
}


def _raw(instance, column):
    """Return what the database holds."""
    with connection.cursor() as cursor:
        cursor.execute(
            f'SELECT "{column}"::text FROM "{instance._meta.db_table}" WHERE id = %s',
            [instance.pk],
        )
        return cursor.fetchone()[0]


def _set_raw(instance, column, value):
    with connection.cursor() as cursor:
        cursor.execute(
            f'UPDATE "{instance._meta.db_table}" SET "{column}" = %s WHERE id = %s',
            [value, instance.pk],
        )


def _reload(instance):
    return type(instance).objects.get(pk=instance.pk)


def _build_dkim_key(**kwargs):
    return models.DKIMKey(
        selector="s",
        public_key="p",
        key_size=2048,
        domain=factories.MailDomainFactory(),
        **kwargs,
    )


def _dkim_key(**kwargs):
    key = _build_dkim_key(**kwargs)
    key.save()
    return key


def _field(model, name):
    return model._meta.get_field(name)


def _read(field, stored):
    return field.from_db_value(stored, None, None)


each_field = pytest.mark.parametrize(
    "create,name,value",
    [
        (factories.ChannelFactory, "encrypted_settings", {"secret": "s3cret"}),
        (_dkim_key, "private_key", "s3cret"),
    ],
    ids=["json", "text"],
)

# Text that could be taken for something else than text.
TEXTS = [
    "",
    " ",
    "é 漢 😀 \u202e",
    "a\x00b\r\n\t",
    "null",
    '{"a": "b"}',
    "gAAAAA is no token",
    LIBRARY_TEXT,
    "x" * 1_000_000,
]


# Values ---------------------------------------------------------------------


@pytest.mark.parametrize("text", TEXTS, ids=range(len(TEXTS)))
def test_any_text_is_read_as_it_was_written(text):
    key, channel = _dkim_key(private_key="x"), factories.ChannelFactory()
    models.DKIMKey.objects.filter(pk=key.pk).update(private_key=text)
    models.Channel.objects.filter(pk=channel.pk).update(encrypted_settings={"a": text})

    assert _reload(key).private_key == text
    assert _reload(channel).encrypted_settings == {"a": text}
    if text.strip():
        assert text not in _raw(key, "private_key")
        assert text not in _raw(channel, "encrypted_settings")


@pytest.mark.parametrize(
    "value,expected",
    [
        ({}, {}),
        ([], []),
        ({"d": {}, "l": [[], ["a"]]}, {"d": {}, "l": [[], ["a"]]}),
        ({"é": "a", "": "b"}, {"é": "a", "": "b"}),
        ("a", "a"),
        # Values come back as strings, the falsy ones too.
        (
            {"n": 993, "f": 1.5, "t": True, "no": False, "none": None},
            {"n": "993", "f": "1.5", "t": "True", "no": "False", "none": "None"},
        ),
    ],
)
def test_json_is_read_back_with_its_values_as_strings(value, expected):
    channel = factories.ChannelFactory()
    models.Channel.objects.filter(pk=channel.pk).update(encrypted_settings=value)
    assert _reload(channel).encrypted_settings == expected

    _reload(channel).save()
    assert _reload(channel).encrypted_settings == expected


def test_null_is_not_encrypted():
    for field in (
        EncryptedTextField(null=True),
        EncryptedJSONStringValuesField(null=True),
    ):
        assert field.get_db_prep_save(None, connection) is None
        assert _read(field, None) is None
    # A null inside a document that something else wrote.
    assert _read(EncryptedJSONStringValuesField(), '{"a": null}') == {"a": None}


def test_the_same_value_is_never_encrypted_the_same():
    field = _field(models.DKIMKey, "private_key")
    assert field.get_prep_value("a") != field.get_prep_value("a")


def test_rows_cannot_be_found_by_an_encrypted_value():
    key = _dkim_key(private_key="s3cret")
    keys = models.DKIMKey.objects.filter(pk=key.pk)
    assert not keys.filter(private_key="s3cret").exists()
    assert keys.filter(private_key__isnull=False).get() == key


def test_an_encrypted_value_a_user_gives_is_not_decrypted():
    """Anyone who has the ciphertext of a secret would read the secret."""
    key = _dkim_key(private_key="s3cret")
    stolen = _raw(key, "private_key")
    for field in (EncryptedTextField(), EncryptedJSONStringValuesField()):
        assert field.to_python(stolen) == stolen
        assert field.clean(stolen, None) == stolen

    channel = factories.ChannelFactory(encrypted_settings={"secret": stolen})
    assert _reload(channel).encrypted_settings == {"secret": stolen}


# Ways to write and read -----------------------------------------------------


@each_field
def test_every_way_to_write_encrypts(create, name, value):
    instance = create(**{name: value})
    manager = type(instance).objects
    other = {"secret": "0ther"} if isinstance(value, dict) else "0ther"

    def check(expected):
        raw = _raw(instance, name)
        assert "s3cret" not in raw and "0ther" not in raw
        assert getattr(_reload(instance), name) == expected

    check(value)
    setattr(instance, name, other)
    instance.save()
    check(other)
    setattr(instance, name, value)
    instance.save(update_fields=[name])
    check(value)
    manager.filter(pk=instance.pk).update(**{name: other})
    check(other)
    setattr(instance, name, value)
    manager.bulk_update([instance], [name])
    check(value)
    manager.update_or_create(pk=instance.pk, defaults={name: other})
    check(other)


def test_bulk_create_encrypts():
    channels = models.Channel.objects.bulk_create(
        [
            factories.ChannelFactory.build(
                mailbox=factories.MailboxFactory(), encrypted_settings={"secret": text}
            )
            for text in ("s3cret", "0ther")
        ]
    )
    for channel, text in zip(channels, ("s3cret", "0ther"), strict=True):
        assert text not in _raw(channel, "encrypted_settings")
        assert _reload(channel).encrypted_settings == {"secret": text}


@pytest.mark.parametrize(
    "expression",
    [
        F("selector"),
        F("private_key"),
        Value("in clear"),
        Value("in clear", output_field=TextField()),
        Lower(Value("in clear", output_field=EncryptedTextField())),
        Cast("selector", EncryptedTextField()),
        Case(When(pk__isnull=False, then=F("selector")), default=Value(None)),
        Case(
            When(pk__isnull=True, then=Value("a", output_field=EncryptedTextField())),
            default=F("selector"),
            output_field=EncryptedTextField(),
        ),
        RawSQL("SELECT 'in clear'", []),
        models.DKIMKey.objects.values("selector")[:1],
    ],
    # Printing the last one would run its query.
    ids=range(10),
)
def test_sql_expressions_are_refused(expression):
    """Django stores their result without giving it to the field."""
    key = _dkim_key(private_key="s3cret")
    keys = models.DKIMKey.objects.filter(pk=key.pk)
    writes = [
        lambda: keys.update(private_key=expression),
        # Without the validation of our models, which makes it a text.
        lambda: Model.save(key),
        lambda: keys.bulk_update([key], ["private_key"]),
    ]

    key.private_key = expression
    for write in writes:
        with (
            pytest.raises(FieldError, match="cannot store an SQL expression") as error,
            transaction.atomic(),
        ):
            write()
        assert "in clear" not in str(error.value)
    assert keys.get().private_key == "s3cret"


def test_sql_expressions_are_refused_on_creation():
    key = _build_dkim_key(private_key=Value("in clear"))
    channel = factories.ChannelFactory.build(
        mailbox=factories.MailboxFactory(),
        encrypted_settings=Value("in clear", JSONField()),
    )
    for instance in (key, channel):
        for write in (Model.save, lambda row: type(row).objects.bulk_create([row])):
            with (
                pytest.raises(FieldError, match="cannot store an SQL expression"),
                transaction.atomic(),
            ):
                write(instance)


def test_bulk_update_writes_many_rows():
    rows = [_dkim_key(private_key="old") for _ in range(3)]
    for row, text in zip(rows, ("s3cret", "", "0ther"), strict=True):
        row.private_key = text
    models.DKIMKey.objects.bulk_update(rows, ["private_key"])
    assert [_reload(row).private_key for row in rows] == ["s3cret", "", "0ther"]
    assert all(_raw(row, "private_key").startswith("gAAAA") for row in rows)


@each_field
def test_every_way_to_read_decrypts(create, name, value):
    instance = create(**{name: value})
    rows = type(instance).objects.filter(pk=instance.pk)

    assert rows.values_list(name, flat=True).get() == value
    assert rows.values(name).get() == {name: value}
    assert getattr(rows.only(name).get(), name) == value
    assert getattr(rows.defer(name).get(), name) == value
    assert [getattr(row, name) for row in rows.iterator()] == [value]
    setattr(instance, name, None)
    instance.refresh_from_db()
    assert getattr(instance, name) == value


@each_field
def test_dump_and_load(settings, create, name, value):
    """A dump holds the secrets in clear: it may be loaded with other keys."""
    instance = create(**{name: value})
    dump = serializers.serialize("json", [instance])
    settings.SECRET_KEY = "new"
    _set_raw(instance, name, json.dumps({}))

    for loaded in serializers.deserialize("json", dump):
        loaded.save()
    assert getattr(_reload(instance), name) == value


# The format of django-fernet-encrypted-fields -------------------------------


def test_reads_what_the_library_wrote(settings):
    channel, key = factories.ChannelFactory(), _dkim_key(private_key="x")
    _set_raw(channel, "encrypted_settings", json.dumps(LIBRARY_JSON))
    _set_raw(key, "private_key", LIBRARY_TEXT)
    settings.SECRET_KEY = LIBRARY_SECRET_KEY
    settings.SALT_KEY = [LIBRARY_SALT]

    expected = {"a": ["1", {"b": "é"}], "on": "False", "d": {}}
    assert _reload(channel).encrypted_settings == expected
    assert _reload(key).private_key == "é s3cret"


def test_writes_what_the_library_reads(settings):
    """The previous version of the app still reads the rows after a rollback."""
    key = base64.urlsafe_b64encode(
        hashlib.pbkdf2_hmac(
            "sha256",
            settings.SECRET_KEY.encode(),
            settings.SALT_KEY[0].encode(),
            100_000,
        )
    )
    channel = factories.ChannelFactory(encrypted_settings={"a": ["é", 1]})
    first, second = json.loads(_raw(channel, "encrypted_settings"))["a"]
    assert Fernet(key).decrypt(first).decode() == "é"
    assert Fernet(key).decrypt(second) == b"1"


@pytest.mark.parametrize(
    "model,name",
    [(models.Channel, "encrypted_settings"), (models.DKIMKey, "private_key")],
)
def test_migrations_name_our_fields(model, name):
    field = _field(model, name)
    assert field.deconstruct()[1] == f"core.fields.{type(field).__name__}"
    assert field.clone().deconstruct()[1:] == field.deconstruct()[1:]


# Keys -----------------------------------------------------------------------


@each_field
@pytest.mark.parametrize("replaced", ["SECRET_KEY", "SALT_KEY", "both"])
def test_keys_can_be_replaced(settings, create, name, value, replaced):
    """Rows are readable with the previous keys, and saved with the new ones."""
    instance = create(**{name: value})
    before = _raw(instance, name)
    if replaced != "SALT_KEY":
        settings.SECRET_KEY_FALLBACKS = [settings.SECRET_KEY]
        settings.SECRET_KEY = "new"
    if replaced != "SECRET_KEY":
        settings.SALT_KEY = ["new salt", *settings.SALT_KEY]

    assert getattr(_reload(instance), name) == value
    assert _raw(instance, name) == before
    _reload(instance).save()
    assert _raw(instance, name) != before

    settings.SECRET_KEY_FALLBACKS = []
    settings.SALT_KEY = settings.SALT_KEY[:1]
    assert getattr(_reload(instance), name) == value


def test_rows_of_every_previous_key_are_readable(settings):
    """Whatever the secret key and the salt were at the time."""
    field, stored = _field(models.DKIMKey, "private_key"), []
    for secret_key in ("k1", "k2", "k3"):
        for salt in ("s1", "s2"):
            settings.SECRET_KEY, settings.SALT_KEY = secret_key, [salt]
            stored.append(field.get_prep_value(f"{secret_key} {salt}"))

    settings.SECRET_KEY_FALLBACKS = ["k2", "k1"]
    settings.SALT_KEY = ["s2", "s1"]
    assert [_read(field, value) for value in stored] == [
        f"{secret_key} {salt}"
        for secret_key in ("k1", "k2", "k3")
        for salt in ("s1", "s2")
    ]


def test_processes_can_change_keys_one_after_the_other(settings):
    """With the new key added as a fallback first, a process that is not
    restarted yet reads what the others write."""
    field, old = _field(models.DKIMKey, "private_key"), settings.SECRET_KEY
    settings.SECRET_KEY, settings.SECRET_KEY_FALLBACKS = "new", [old]
    written_by_new = field.get_prep_value("a")
    settings.SECRET_KEY, settings.SECRET_KEY_FALLBACKS = old, ["new"]
    written_by_old = field.get_prep_value("b")
    assert _read(field, written_by_new) == "a"
    settings.SECRET_KEY, settings.SECRET_KEY_FALLBACKS = "new", [old]
    assert _read(field, written_by_old) == "b"


def test_previous_keys_are_read_from_the_environment(monkeypatch):
    monkeypatch.setenv("DJANGO_SECRET_KEY_FALLBACKS", "old1,old2")
    setting = copy.copy(vars(Base)["SECRET_KEY_FALLBACKS"])
    assert setting.setup("SECRET_KEY_FALLBACKS") == ["old1", "old2"]


def test_nothing_is_encrypted_without_a_salt(settings):
    settings.SALT_KEY = []
    for field, value in (
        (EncryptedTextField(), "a"),
        (EncryptedJSONStringValuesField(), {"a": "b"}),
    ):
        with pytest.raises(ImproperlyConfigured, match="SALT_KEY"):
            field.get_prep_value(value)
    with pytest.raises(ImproperlyConfigured, match="SALT_KEY") as error:
        _read(EncryptedTextField(), LIBRARY_TEXT)
    # An error report holds the local variables.
    for entry in error.traceback[1:]:
        assert settings.SECRET_KEY not in repr(entry.frame.f_locals)


# The command that encrypts again ---------------------------------------------


def _reencrypt(*args):
    output = StringIO()
    call_command("reencrypt_fields", *args, stdout=output)
    return output.getvalue()


def _delete_other_dkim_keys(*instances):
    """A new domain has one."""
    pks = [instance.pk for instance in instances]
    models.DKIMKey.objects.exclude(pk__in=pks).delete()


def _replace_keys(settings, replaced):
    if replaced != "SALT_KEY":
        settings.SECRET_KEY_FALLBACKS = [settings.SECRET_KEY]
        settings.SECRET_KEY = "new"
    if replaced != "SECRET_KEY":
        settings.SALT_KEY = ["new salt", *settings.SALT_KEY]


def _remove_previous_keys(settings):
    settings.SECRET_KEY_FALLBACKS = []
    settings.SALT_KEY = settings.SALT_KEY[:1]


@each_field
@pytest.mark.parametrize("replaced", ["SECRET_KEY", "SALT_KEY", "both"])
def test_reencrypt(settings, create, name, value, replaced):
    """The previous keys can be removed after it."""
    instances = [create(**{name: value}) for _ in range(2)]
    updated_at = [_reload(instance).updated_at for instance in instances]
    before = [_raw(instance, name) for instance in instances]
    _replace_keys(settings, replaced)
    current = create(**{name: value})
    current_raw = _raw(current, name)
    _delete_other_dkim_keys(*instances, current)

    label = f"core.{type(current).__name__}.{name}"
    expected = f"{label}: 3 value(s), 2 to encrypt again, 0 unreadable\n"
    assert expected in _reencrypt("--dry-run")
    assert [_raw(instance, name) for instance in instances] == before

    expected = f"{label}: 3 value(s), 2 encrypted again, 0 unreadable\n"
    assert expected in _reencrypt()
    assert [_reload(instance).updated_at for instance in instances] == updated_at
    assert _raw(current, name) == current_raw

    after = [_raw(instance, name) for instance in instances]
    expected = f"{label}: 3 value(s), 0 encrypted again, 0 unreadable\n"
    assert expected in _reencrypt()
    assert [_raw(instance, name) for instance in instances] == after

    _remove_previous_keys(settings)
    for instance in (*instances, current):
        assert getattr(_reload(instance), name) == value


def test_reencrypt_keeps_the_rest_of_a_document(settings):
    """Part of it can use the current keys already."""
    channel = factories.ChannelFactory()
    old = _get_fernet().encrypt(b"old").decode()
    _replace_keys(settings, "both")
    new = _get_fernet().encrypt(b"new").decode()
    document = {"é": [old, {"b": new}], "null": None, "d": {}, "l": []}
    _set_raw(channel, "encrypted_settings", json.dumps(document))

    _reencrypt()
    stored = json.loads(_raw(channel, "encrypted_settings"))
    assert stored["é"][0] != old
    assert stored == {**document, "é": [stored["é"][0], {"b": new}]}
    _remove_previous_keys(settings)
    assert _reload(channel).encrypted_settings == {
        "é": ["old", {"b": "new"}],
        "null": None,
        "d": {},
        "l": [],
    }


@each_field
def test_reencrypt_leaves_what_no_key_decrypts(settings, create, name, value):
    right_key = settings.SECRET_KEY
    settings.SECRET_KEY = "lost"
    lost = create(**{name: value})
    before = _raw(lost, name)
    settings.SECRET_KEY = right_key
    others = [create(**{name: value}) for _ in range(2)]
    _delete_other_dkim_keys(lost, *others)
    _replace_keys(settings, "SECRET_KEY")

    for args in (["--dry-run"], []):
        output = StringIO()
        with pytest.raises(CommandError, match=r"No key decrypts 1 value\(s\)"):
            call_command("reencrypt_fields", *args, stdout=output)
        assert f"  unreadable: {lost.pk}\n" in output.getvalue()
    assert _raw(lost, name) == before

    _remove_previous_keys(settings)
    assert [getattr(_reload(other), name) for other in others] == [value, value]


def test_reencrypt_does_not_overwrite_what_is_saved_meanwhile(settings):
    key = _dkim_key(private_key="before")
    _delete_other_dkim_keys(key)
    _replace_keys(settings, "SECRET_KEY")
    rotate = EncryptedTextField.rotate

    def save_meanwhile(field, stored):
        models.DKIMKey.objects.filter(pk=key.pk).update(private_key="after")
        return rotate(field, stored)

    with mock.patch.object(EncryptedTextField, "rotate", save_meanwhile):
        output = _reencrypt()
    assert "private_key: 1 value(s), 0 encrypted again" in output
    assert _reload(key).private_key == "after"


def test_reencrypt_finds_every_encrypted_column():
    """Their names are the lines of its report."""
    columns = {
        str(field)
        for model in apps.get_models()
        for field in model._meta.get_fields()
        if type(field).__module__ == "core.fields"
    }
    assert columns == {"core.Channel.encrypted_settings", "core.DKIMKey.private_key"}
    lines = _reencrypt().splitlines()
    assert sorted(line.split(":")[0] for line in lines) == sorted(columns)


# Values that no key decrypts ------------------------------------------------


@each_field
@pytest.mark.parametrize("setting", ["SECRET_KEY", "SALT_KEY"])
def test_a_row_saved_with_the_wrong_key_is_not_changed(
    settings, caplog, create, name, value, setting
):
    instance = create(**{name: value})
    before, right_key = _raw(instance, name), getattr(settings, setting)

    setattr(settings, setting, "wrong" if setting == "SECRET_KEY" else ["wrong"])
    unreadable = _reload(instance)
    stored = getattr(unreadable, name)
    assert isinstance(stored, UnreadableValue)
    assert not stored
    assert f"Cannot decrypt a value of core.{type(instance).__name__}" in caplog.text
    assert "gAAAA" not in caplog.text

    unreadable.save()
    assert _raw(instance, name) == before
    type(instance).objects.bulk_update([unreadable], [name])
    assert _raw(instance, name) == before
    for copied in (copy.deepcopy(unreadable), pickle.loads(pickle.dumps(unreadable))):
        copied.save()
        assert _raw(instance, name) == before

    setattr(settings, setting, right_key)
    assert getattr(_reload(instance), name) == value


@each_field
def test_an_unreadable_value_can_be_replaced(settings, create, name, value):
    instance = create(**{name: value})
    settings.SECRET_KEY = "new"
    unreadable = _reload(instance)
    setattr(unreadable, name, value)
    unreadable.save()
    assert getattr(_reload(instance), name) == value


@each_field
def test_an_unreadable_value_is_not_dumped(settings, create, name, value):
    """Loading the dump would encrypt it again."""
    instance = create(**{name: value})
    settings.SALT_KEY = ["wrong"]
    with pytest.raises(ValueError, match="Cannot dump"):
        serializers.serialize("json", [_reload(instance)])


def test_an_encrypted_value_that_is_not_text_is_unreadable():
    stored = _get_fernet().encrypt(b"\xff").decode()
    assert isinstance(_read(EncryptedTextField(), stored), UnreadableValue)


def _change(token, position):
    other = "A" if token[position] != "A" else "B"
    return token[:position] + other + token[position + 1 :]


@pytest.mark.parametrize(
    "damage",
    [
        lambda token: _change(token, 0),
        lambda token: _change(token, 5),
        lambda token: _change(token, 40),
        lambda token: _change(token, len(token) - 5),
        lambda token: token[:-8],
        lambda token: token + token,
        lambda token: "in clear",
        lambda token: "é",
    ],
)
def test_damaged_or_clear_data_is_not_taken_for_a_secret(damage):
    key = _dkim_key(private_key="s3cret")
    damaged = damage(_raw(key, "private_key"))
    _set_raw(key, "private_key", damaged)
    assert isinstance(_reload(key).private_key, UnreadableValue)
    _reload(key).save()
    assert _raw(key, "private_key") == damaged

    channel = factories.ChannelFactory(encrypted_settings={"a": "b", "secret": "s"})
    document = json.loads(_raw(channel, "encrypted_settings"))
    document["secret"] = damaged
    _set_raw(channel, "encrypted_settings", json.dumps(document))
    assert isinstance(_reload(channel).encrypted_settings, UnreadableValue)
    _reload(channel).save()
    assert json.loads(_raw(channel, "encrypted_settings")) == document


def test_an_empty_text_in_the_database_is_unreadable():
    """An empty text that the field wrote is encrypted too."""
    assert isinstance(_read(EncryptedTextField(), ""), UnreadableValue)


@pytest.mark.parametrize("document", ['{"a": 1}', "[true]", "5", '"a"'])
def test_json_in_clear_is_unreadable(document):
    channel = factories.ChannelFactory()
    _set_raw(channel, "encrypted_settings", document)
    assert isinstance(_reload(channel).encrypted_settings, UnreadableValue)
    _reload(channel).save()
    assert _raw(channel, "encrypted_settings") == document


@pytest.mark.parametrize(
    "channel_type", [enums.ChannelTypes.API_KEY, enums.ChannelTypes.WEBHOOK]
)
def test_an_unreadable_secret_is_not_regenerated(settings, channel_type):
    """It would be encrypted with the wrong key, and the old one lost."""
    channel = factories.ChannelFactory(
        type=channel_type, encrypted_settings={"secret": "s3cret"}
    )
    before = _raw(channel, "encrypted_settings")
    settings.SALT_KEY = ["wrong"]
    with pytest.raises(ImproperlyConfigured):
        _reload(channel).rotate_secret()
    assert _raw(channel, "encrypted_settings") == before


def test_an_api_key_is_refused_when_its_hash_is_unreadable(settings, client):
    channel, plaintext = factories.make_api_key_channel(
        scopes=(enums.ChannelApiKeyScope.MESSAGES_SEND.value,)
    )
    settings.SALT_KEY = ["wrong"]
    response = client.post(
        "/api/v1.0/submit/",
        HTTP_X_CHANNEL_ID=str(channel.id),
        HTTP_X_API_KEY=plaintext,
    )
    assert response.status_code == 401


def test_imports_are_listed_when_one_is_unreadable(settings, client):
    access = factories.MailboxAccessFactory(role=enums.MailboxRoleChoices.ADMIN)
    create_import_channel(
        source_type=enums.ImportSource.IMAP.value,
        recipient=access.mailbox,
        user=access.user,
        imap_credentials={"username": "u", "password": "p"},
    )
    settings.SALT_KEY = ["wrong"]
    client.force_login(access.user)
    response = client.get(f"/api/v1.0/mailboxes/{access.mailbox.id}/imports/")
    assert response.status_code == 200
    assert [row["imap_username"] for row in response.json()] == [None]


def test_an_import_goes_on_once_its_credentials_are_readable_again(settings):
    channel = create_import_channel(
        source_type=enums.ImportSource.IMAP.value,
        recipient=factories.MailboxFactory(),
        user=factories.UserFactory(),
        imap_credentials={
            "imap_server": "imap.test",
            "imap_port": 993,
            "use_ssl": True,
            "username": "u",
            "password": "p",
        },
    )
    right_key, settings.SALT_KEY = settings.SALT_KEY, ["wrong"]
    limits = {enums.ImportSource.IMAP.value: 3}
    with (
        mock.patch("core.services.importer.imap.IMAPConnectionManager") as imap,
        mock.patch.dict("core.services.importer.tasks.STUCK_RETRY_LIMITS", limits),
    ):
        imap.side_effect = TimeoutError
        # More runs than an import can be stuck for.
        for _ in range(4):
            assert run_import_task(str(channel.id))["status"] == "RETRY"
        imap.assert_not_called()
        assert _reload(channel).is_active

        settings.SALT_KEY = right_key
        assert run_import_task(str(channel.id))["status"] == "RETRY"
        imap.assert_called_once()


def test_no_request_is_sent_without_the_credentials_of_a_calendar(settings):
    channel = factories.ChannelFactory(
        type=enums.ChannelTypes.CALDAV,
        settings={"url": "https://caldav.test/"},
        encrypted_settings={"username": "u", "password": "p"},
    )
    settings.SALT_KEY = ["wrong"]
    with pytest.raises(ValueError, match="unreadable"):
        CalDAVService.from_channel(_reload(channel))


def test_no_message_is_sent_unsigned_when_the_dkim_key_is_unreadable(settings):
    domain = factories.MailDomainFactory()
    key = domain.generate_dkim_key()
    message = b"From: a@b.test\r\n\r\nbody"
    in_clear = key.private_key
    assert sign_message_dkim(message, domain)

    settings.SALT_KEY = ["wrong"]
    with pytest.raises(DKIMSigningError):
        sign_message_dkim(message, domain)
    # Nor signed with a key that was put there in clear.
    _set_raw(key, "private_key", in_clear)
    with pytest.raises(DKIMSigningError):
        sign_message_dkim(message, domain)


@pytest.mark.parametrize(
    "blocking,decision", [(True, Decision.RETRY), (False, Decision.CONTINUE)]
)
def test_a_webhook_with_an_unreadable_secret_is_not_skipped(
    settings, blocking, decision
):
    """A blocking one can be what filters the messages."""
    channel = factories.ChannelFactory(
        type=enums.ChannelTypes.WEBHOOK, encrypted_settings={"secret": "s3cret"}
    )
    settings.SALT_KEY = ["wrong"]
    with mock.patch("core.mda.dispatch_webhooks.SSRFSafeSession") as session:
        result = _deliver_signed_webhook(
            channel=_reload(channel),
            mailbox=channel.mailbox,
            url="https://hook.test/",
            content_type="application/json",
            body_bytes=b"{}",
            envelope_headers={},
            blocking=blocking,
        )
    assert result.decision == decision
    session.assert_not_called()


# Threads --------------------------------------------------------------------


@each_field
def test_row_read_during_the_validation_of_another(create, name, value):
    """A row loaded while another thread validates one is decrypted, and saving
    it does not encrypt its value again."""
    instance = create(**{name: value})
    read = []
    validate = Field.run_validators

    def load_meanwhile(field, cleaned):
        if field.name == name and not read:
            read.append(_reload(instance))
        return validate(field, cleaned)

    with mock.patch.object(Field, "run_validators", load_meanwhile):
        instance.save()

    assert getattr(read[0], name) == value
    read[0].save()
    assert getattr(_reload(instance), name) == value


@pytest.mark.parametrize(
    "field,value",
    [
        (EncryptedTextField(), "s3cret"),
        (EncryptedJSONStringValuesField(), {"a": ["s3cret"]}),
    ],
    ids=["text", "json"],
)
def test_a_refused_value_does_not_change_the_next_reads(field, value):
    stored = field.get_prep_value(value)
    stored = stored if isinstance(stored, str) else json.dumps(stored)
    with pytest.raises(ValidationError):
        field.clean(None, None)
    assert _read(field, stored) == value


@pytest.mark.parametrize(
    "field,value",
    [
        (EncryptedTextField(), "s3cret"),
        (EncryptedJSONStringValuesField(), {"a": ["s3cret"]}),
    ],
    ids=["text", "json"],
)
def test_threads_share_a_field(field, value):
    """Each thread validates, writes and reads its own values."""
    start = threading.Barrier(8)

    def work(number):
        mine = (
            f"{value} {number}"
            if isinstance(value, str)
            else {**value, "n": str(number)}
        )
        start.wait()
        for _ in range(200):
            assert field.clean(mine, None) == mine
            with pytest.raises(ValidationError):
                field.clean(None, None)
            stored = field.get_prep_value(mine)
            stored = stored if isinstance(stored, str) else json.dumps(stored)
            assert "s3cret" not in stored
            assert _read(field, stored) == mine
        return True

    # Nothing is derived yet: the threads start with the keys too.
    _build_fernet.cache_clear()
    with ThreadPoolExecutor(8) as pool:
        assert all(pool.map(work, range(8)))


def test_keys_are_derived_once():
    """It takes several milliseconds for each."""
    field = EncryptedTextField()
    _build_fernet.cache_clear()
    for _ in range(5):
        _read(field, field.get_prep_value("a"))
    assert _build_fernet.cache_info().misses == 1
