"""Tests for the ``reparse_messages`` management command."""

import datetime
from io import StringIO
from unittest.mock import call, patch

from django.core.management import call_command
from django.core.management.base import CommandError
from django.db import connection
from django.test.utils import CaptureQueriesContext

import pytest
from jmap_email import parse_email

from core import factories, models
from core.management.commands.reparse_messages import _snippet_source
from core.mda.utils import message_snippet

pytestmark = pytest.mark.django_db

# Stored before the parser removed bidi overrides from subjects and names.
_RLO = chr(0x202E)
_OLD_SUBJECT = f"invoice{_RLO}fdp.exe"
_OLD_NAME = f"Bob{_RLO}"
_RAW = (
    b"From: Bob <bob@example.com>\r\nTo: b@example.com\r\n"
    b"Subject: =?utf-8?q?invoice=E2=80=AEfdp.exe?=\r\n"
    b"Message-ID: <m1@example.com>\r\n\r\nhello\r\n"
)


def _thread(raw=_RAW, **message_fields):
    """A thread holding one received message, stored as before the change."""
    mailbox = factories.MailboxFactory()
    sender = factories.CorrespondentFactory(
        email="bob@example.com", name=_OLD_NAME, mailbox=mailbox
    )
    thread = factories.ThreadFactory(subject=_OLD_SUBJECT)
    message = factories.MessageFactory(
        thread=thread,
        sender=sender,
        raw_mime=raw,
        **{
            "subject": _OLD_SUBJECT,
            "mime_id": "m1@example.com",
            "is_sender": False,
            **message_fields,
        },
    )
    factories.MessageRecipientFactory(
        message=message,
        type=models.MessageRecipientTypeChoices.TO,
        correspondent=factories.CorrespondentFactory(
            email="b@example.com", mailbox=mailbox
        ),
    )
    thread.update_stats()
    return thread, message


def _run(*args):
    out = StringIO()
    with CaptureQueriesContext(connection) as queries:
        call_command("reparse_messages", *args, stdout=out)
    writes = [
        q["sql"]
        for q in queries.captured_queries
        if q["sql"].lstrip().upper().startswith(("UPDATE", "INSERT", "DELETE"))
    ]
    return out.getvalue(), writes


def test_dry_run_reports_and_writes_nothing():
    thread, message = _thread()

    output, writes = _run()

    assert writes == []
    assert "message subject: 1" in output
    assert "thread subject: 1" in output
    assert "correspondent name: 1" in output
    message.refresh_from_db()
    thread.refresh_from_db()
    assert message.subject == _OLD_SUBJECT
    assert thread.subject == _OLD_SUBJECT
    assert message.sender.name == _OLD_NAME


def test_apply_writes_what_differs_and_only_once():
    thread, message = _thread()

    output, writes = _run("--apply")

    assert writes
    message.refresh_from_db()
    thread.refresh_from_db()
    assert message.subject == "invoicefdp.exe"
    assert thread.subject == "invoicefdp.exe"
    assert message.sender.name == "Bob"
    assert thread.sender_names == ["Bob"]
    assert "thread sender_names: 1" in output
    assert "differs, kept" not in output

    output, writes = _run("--apply")

    assert writes == []
    assert "subject" not in output


def test_a_thread_subject_set_on_purpose_is_kept():
    thread, _message = _thread()
    models.Thread.objects.filter(id=thread.id).update(subject="Renamed")

    _run("--apply")

    thread.refresh_from_db()
    assert thread.subject == "Renamed"


def test_a_message_we_sent_keeps_its_subject():
    _thread_, message = _thread(is_sender=True)

    output, _writes = _run("--apply")

    message.refresh_from_db()
    assert message.subject == _OLD_SUBJECT
    assert "message subject (sent, kept): 1" in output


def test_what_decides_threading_and_delivery_is_reported_not_changed():
    """Repeated Cc headers are now merged (RFC 5322 §4.5.3): the second
    one's address is reported missing, not added."""
    raw = _RAW.replace(
        b"To: b@example.com\r\n", b"To: b@example.com\r\nCc: c@x.com\r\n"
    )
    _thread_, message = _thread(raw=raw, mime_id="other@example.com")

    output, _writes = _run("--apply")

    message.refresh_from_db()
    assert message.mime_id == "other@example.com"
    assert message.recipients.count() == 1
    assert f"differs, kept: Message-ID: 1 ({message.id})" in output
    assert f"differs, kept: recipients: 1 ({message.id})" in output


def test_unparseable_and_refused_messages_are_reported():
    _t1, unparseable = _thread(
        raw=b"From: a@x\r\nX-Big: " + b"a" * 200_000 + b"\r\n\r\n"
    )
    _t2, refused = _thread(raw=_RAW.replace(b"\r\n\r\n", b"\r\nSubject: again\r\n\r\n"))

    output, _writes = _run()

    assert f"unparseable: 1 ({unparseable.id})" in output
    assert f"would be refused: duplicate_headers: 1 ({refused.id})" in output


def test_received_repeated_mime_header_is_reported():
    raw = _RAW.replace(
        b"\r\n\r\n",
        b"\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\n\r\n",
    )
    _thread_, message = _thread(raw=raw)
    _sent_thread, _sent = _thread(raw=raw, is_sender=True)

    output, _writes = _run()

    assert f"received, A Content-Type header is repeated: 1 ({message.id})" in output


def test_widget_referer_moves_to_postmark():
    """Only for widget messages: in other mail the header is the sender's."""
    raw = b"X-StMsg-Widget-Referer: https://example.com/contact\r\n" + _RAW
    _t1, widget = _thread(
        raw=raw,
        channel=factories.ChannelFactory(type="widget"),
        postmark={"auth": "none"},
    )
    _t2, smtp = _thread(raw=raw, channel=factories.ChannelFactory(type="mta"))
    _t3, unknown = _thread(raw=raw)

    output, _writes = _run("--apply")

    widget.refresh_from_db()
    smtp.refresh_from_db()
    unknown.refresh_from_db()
    assert widget.postmark == {
        "auth": "none",
        "widget-referer": "https://example.com/contact",
    }
    assert smtp.postmark is None
    assert unknown.postmark is None
    assert f"message widget-referer: 1 ({widget.id})" in output


def test_resume_from_starts_after_the_given_thread():
    first, _ = _thread()
    second, _ = _thread()
    ordered = sorted([first.id, second.id])

    output, _writes = _run("--resume-from", str(ordered[0]))

    assert "Dry run: 1 threads" in output
    assert f"resume-from: {ordered[1]}" in output
    with pytest.raises(CommandError):
        call_command("reparse_messages", "--resume-from", "nope", stdout=StringIO())


def test_before_takes_only_older_threads():
    old, _ = _thread()
    _thread()
    models.Thread.objects.filter(id=old.id).update(
        created_at=datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    )

    output, _writes = _run("--before", "2021-01-01")

    assert "Dry run: 1 threads" in output
    assert f"resume-from: {old.id}" in output
    with pytest.raises(CommandError):
        call_command("reparse_messages", "--before", "nope", stdout=StringIO())


def test_a_large_blob_is_not_read():
    thread, message = _thread()
    models.Blob.objects.filter(id=message.blob_id).update(size=2 * 1024 * 1024)

    with patch.object(models.Blob, "get_content") as get_content:
        output, _writes = _run("--apply", "--max-blob-size", "1")

    get_content.assert_not_called()
    assert f"skipped: large blob: 1 ({message.id})" in output
    assert f"thread stats skipped: large latest blob: 1 ({thread.id})" in output
    message.refresh_from_db()
    thread.refresh_from_db()
    assert message.subject == _OLD_SUBJECT
    assert thread.subject == _OLD_SUBJECT


def test_a_thread_is_renamed_when_its_latest_blob_is_skipped():
    """A later run no longer sees the old subject of the message, so the
    thread is renamed with it, its stats left as they are."""
    thread, message = _thread()
    latest = factories.MessageFactory(
        thread=thread,
        sender=message.sender,
        raw_mime=b"From: bob@example.com\r\nSubject: Other\r\n\r\nx\r\n",
        subject="Other",
        is_sender=False,
    )
    models.Blob.objects.filter(id=latest.blob_id).update(size=2 * 1024 * 1024)

    output, _writes = _run("--apply", "--max-blob-size", "1")

    assert f"thread stats skipped: large latest blob: 1 ({thread.id})" in output
    message.refresh_from_db()
    thread.refresh_from_db()
    assert message.subject == "invoicefdp.exe"
    assert thread.subject == "invoicefdp.exe"


def test_a_message_is_renamed_with_its_thread_or_not_at_all():
    _thread_, message = _thread()

    with (
        patch.object(models.Thread, "save", side_effect=RuntimeError("killed")),
        pytest.raises(RuntimeError),
    ):
        _run("--apply")

    message.refresh_from_db()
    assert message.subject == _OLD_SUBJECT


def test_a_dry_run_says_what_it_cannot_report():
    _thread()

    output, _writes = _run()

    assert "only reported with --apply" in output


def test_the_snippet_source_holds_no_attachment():
    raw = (
        b"From: bob@example.com\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
        b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
        b"--b\r\nContent-Type: application/pdf\r\n"
        b"Content-Disposition: attachment; filename=a.pdf\r\n\r\n"
        + b"x" * 10_000
        + b"\r\n--b--\r\n"
    )
    parsed = parse_email(raw, extensions=True, body_values=False)
    source = _snippet_source(parsed)
    assert set(source) == {"preview", "textBody", "htmlBody"}
    assert message_snippet(source) == message_snippet(parsed) == "hello"


def test_sleep_pauses_after_each_batch():
    _thread()
    _thread()

    with patch("core.management.commands.reparse_messages.time.sleep") as sleep:
        _run("--batch-size", "1", "--sleep", "0.5")

    assert sleep.call_args_list == [call(0.5), call(0.5)]
