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
from core.management.commands.reparse_messages import Command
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


def test_apply_writes_only_the_fields_reparsed():
    """Neither a bin or archive date written as a side effect, nor any other
    field validated again."""
    thread, message = _thread()
    models.Message.objects.filter(id=message.id).update(
        is_archived=True, archived_at=None, is_trashed=True, trashed_at=None
    )

    with patch.object(
        models.Message, "full_clean", side_effect=AssertionError("validated")
    ):
        _run("--apply")

    message.refresh_from_db()
    thread.refresh_from_db()
    assert message.subject == "invoicefdp.exe"
    assert thread.subject == "invoicefdp.exe"
    assert message.archived_at is None
    assert message.trashed_at is None


@pytest.mark.parametrize(
    ("args", "raw", "reindexed"),
    [
        # Nothing stored changes, but the body shown (and indexed) may have.
        (("--apply",), b"From: a@example.com\r\nSubject: s\r\n\r\nhi\r\n", True),
        ((), b"From: a@example.com\r\nSubject: s\r\n\r\nhi\r\n", False),
        # Unparseable: nothing to index anew.
        (("--apply",), b"From: a@x\r\nX-Big: " + b"a" * 200_000 + b"\r\n\r\n", False),
    ],
)
def test_a_thread_reparsed_is_reindexed(
    args, raw, reindexed, settings, django_capture_on_commit_callbacks
):
    settings.OPENSEARCH_INDEX_THREADS = True
    thread, _ = _thread(raw=raw, subject="s")

    with (
        patch(
            "core.management.commands.reparse_messages.enqueue_thread_reindex"
        ) as enqueue,
        django_capture_on_commit_callbacks(execute=True),
    ):
        _run(*args)

    assert enqueue.call_args_list == ([call(thread.id)] if reindexed else [])


def test_a_correspondent_name_reads_as_the_parser_gives_it():
    """A control is "?", as rspamd showed it, not deleted; a line break is a
    space."""
    correspondent = factories.CorrespondentFactory(email="c@example.com", name="ok")
    models.Correspondent.objects.filter(id=correspondent.id).update(
        name="inv\x01oice\r\nx"
    )

    _run("--apply")

    correspondent.refresh_from_db()
    assert correspondent.name == "inv?oice x"


def test_a_correspondent_name_with_nothing_left_is_removed():
    """A correspondent is never named after its address."""
    correspondent = factories.CorrespondentFactory(email="c@example.com", name="ok")
    models.Correspondent.objects.filter(id=correspondent.id).update(name=_RLO)

    _run("--apply")

    correspondent.refresh_from_db()
    assert correspondent.name is None


def test_a_correspondent_with_an_address_now_refused_is_reported_not_fatal():
    """Saving the correspondent would validate its address and stop the run."""
    correspondent = factories.CorrespondentFactory(email="c@example.com", name="ok")
    models.Correspondent.objects.filter(id=correspondent.id).update(
        email="=?utf-8?q?c?=@example.com", name=f"Carol{_RLO}"
    )
    _thread()

    output, _writes = _run("--apply")

    assert f"correspondent email no longer valid: 1 ({correspondent.id})" in output
    correspondent.refresh_from_db()
    assert correspondent.name == "Carol"
    assert models.Message.objects.get().subject == "invoicefdp.exe"


def test_a_message_split_away_during_the_run_is_left_to_the_next():
    """Renamed with the thread it is in, so not under a thread it left."""
    thread, message = _thread()
    other = factories.ThreadFactory(subject=_OLD_SUBJECT)
    check = Command._check  # pylint: disable=protected-access

    def check_then_split(*args):
        fields = check(*args)
        models.Message.objects.filter(id=message.id).update(thread=other)
        return fields

    with patch.object(Command, "_check", staticmethod(check_then_split)):
        output, _writes = _run("--apply")

    assert f"moved to another thread, kept: 1 ({message.id})" in output
    message.refresh_from_db()
    assert message.subject == _OLD_SUBJECT

    _run("--apply")

    message.refresh_from_db()
    other.refresh_from_db()
    assert message.subject == other.subject == "invoicefdp.exe"
    thread.refresh_from_db()
    assert thread.subject == "invoicefdp.exe"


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
        b"To: b@example.com\r\n",
        b"To: b@example.com\r\nCc: c@x.com\r\nCc: d@x.com\r\n",
    )
    _thread_, message = _thread(raw=raw, mime_id="other@example.com")
    factories.MessageRecipientFactory(
        message=message,
        type=models.MessageRecipientTypeChoices.CC,
        correspondent=factories.CorrespondentFactory(
            email="c@x.com", mailbox=message.sender.mailbox
        ),
    )

    output, _writes = _run("--apply")

    message.refresh_from_db()
    assert message.mime_id == "other@example.com"
    assert message.recipients.count() == 2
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


def test_sent_messages_are_not_reported_as_refused():
    _thread(
        raw=_RAW.replace(b"\r\n\r\n", b"\r\nSubject: again\r\n\r\n"), is_sender=True
    )

    output, _writes = _run()

    assert "would be refused" not in output


@pytest.mark.parametrize(
    "repeated",
    [b"Subject: again\r\n", b"Return-Path: <a@x.test>\r\nReturn-Path: <b@x.test>\r\n"],
)
@pytest.mark.parametrize("accepted", [True, False])
def test_a_repeated_header_accepted_is_not_reported_as_refused(
    settings, repeated, accepted
):
    if accepted:
        settings.MESSAGES_INBOUND_ACCEPTED_DEFECTS = ["DuplicateScalarHeaderDefect"]
    _thread(raw=_RAW.replace(b"\r\n\r\n", b"\r\n" + repeated + b"\r\n"))

    output, _writes = _run()

    assert ("would be refused: duplicate_headers" in output) is not accepted


def test_received_repeated_mime_header_is_reported():
    raw = _RAW.replace(
        b"\r\n\r\n",
        b"\r\nContent-Type: text/plain\r\nContent-Type: text/html\r\n\r\n",
    )
    _thread_, message = _thread(raw=raw)
    _sent_thread, _sent = _thread(raw=raw, is_sender=True)

    output, _writes = _run()

    assert f"received, A Content-Type header is repeated: 1 ({message.id})" in output


def test_an_attachment_name_not_read_is_reported():
    """What reading names only from headers every reader reads alike costs."""

    def raw(*headers):
        part = b"".join(header + b"\r\n" for header in headers)
        return _RAW.replace(
            b"\r\n\r\nhello\r\n",
            b"\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n"
            b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
            b"--b\r\n" + part + b"\r\nPDF\r\n--b--\r\n",
        )

    _t1, unread = _thread(
        raw=raw(
            b"Content-Type: application/pdf",
            b"Content-Disposition: attachment; filename=my file.pdf",
        )
    )
    _t2, _read = _thread(
        raw=raw(
            b'Content-Type: application/pdf; name="a.pdf"',
            b"Content-Disposition: attachment",
        )
    )
    _t3, _none = _thread(raw=raw(b"Content-Type: application/pdf"))

    output, _writes = _run()

    assert f"attachment name not read: 1 ({unread.id})" in output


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
    # SMTP mail has no channel, nor has a message of a deleted widget channel.
    assert f"widget-referer header kept: no channel: 1 ({unknown.id})" in output

    output, _writes = _run("--apply")

    assert "message widget-referer" not in output


def test_widget_referer_keeps_a_postmark_written_meanwhile():
    """The postmark is read before the blobs are parsed: what another writer
    adds in between stays."""
    raw = b"X-StMsg-Widget-Referer: https://example.com/contact\r\n" + _RAW
    _t1, widget = _thread(
        raw=raw,
        channel=factories.ChannelFactory(type="widget"),
        postmark={"auth": "none"},
    )
    check = Command._check

    def check_then_write(message, *args):
        fields = check(message, *args)
        models.Message.objects.filter(id=message.id).update(
            postmark={"auth": "none", "spam": True}
        )
        return fields

    with patch.object(Command, "_check", staticmethod(check_then_write)):
        _run("--apply")

    widget.refresh_from_db()
    assert widget.postmark == {
        "auth": "none",
        "spam": True,
        "widget-referer": "https://example.com/contact",
    }


def test_a_date_and_a_sender_that_read_otherwise_are_reported():
    raw = _RAW.replace(
        b"From: Bob <bob@example.com>",
        b"From: eve@example.com\r\nDate: Mon, 26 May 2025 20:13:44 +0200",
    )
    _thread_, message = _thread(
        raw=raw, sent_at=datetime.datetime(2020, 1, 1, tzinfo=datetime.UTC)
    )

    output, _writes = _run()

    assert f"differs, kept: date: 1 ({message.id})" in output
    assert f"differs, kept: sender: 1 ({message.id})" in output


@pytest.mark.parametrize("option", ["--batch-size", "--concurrency"])
def test_counts_must_be_positive(option):
    with pytest.raises(CommandError, match=">= 1"):
        _run(option, "0")


def test_limit_zero_takes_every_thread():
    for _ in range(3):
        _thread()

    output, _writes = _run("--limit", "0", "--batch-size", "1")

    assert "Dry run: 3 threads" in output
    with pytest.raises(CommandError, match="--limit must be >= 0"):
        _run("--limit", "-1")


def test_the_counts_so_far_are_printed_on_the_way():
    for _ in range(3):
        _thread()

    with patch("core.management.commands.reparse_messages._REPORT_EVERY", 2):
        output, _writes = _run("--batch-size", "1")

    lines = output.splitlines()
    second, third = (
        lines.index(next(line for line in lines if line.startswith(f"{n} threads,")))
        for n in (2, 3)
    )
    counts = [line for line in lines if line.startswith("message subject:")]
    assert counts[0].startswith("message subject: 2 (")
    assert lines.index(counts[0]) in range(second, third)
    assert counts[1].startswith("message subject: 3 (")
    assert len(counts) == 2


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
    thread, message = _thread()

    with patch.object(models.Thread, "save", side_effect=RuntimeError("killed")):
        output, _writes = _run("--apply")

    message.refresh_from_db()
    assert message.subject == _OLD_SUBJECT
    assert f"error, not updated: 1 ({thread.id})" in output


def test_a_thread_that_fails_does_not_stop_the_next_ones():
    threads = sorted([_thread(), _thread()], key=lambda pair: pair[0].id)
    first_save = models.Thread.save
    calls = []

    def save(self, *args, **kwargs):
        calls.append(self.id)
        if len(calls) == 1:
            raise RuntimeError("killed")
        return first_save(self, *args, **kwargs)

    with patch.object(models.Thread, "save", save):
        output, _writes = _run("--apply")

    (failed, kept), (_done, renamed) = threads
    kept.refresh_from_db()
    renamed.refresh_from_db()
    assert kept.subject == _OLD_SUBJECT
    assert renamed.subject != _OLD_SUBJECT
    assert f"error, not updated: 1 ({failed.id})" in output


def test_a_dry_run_says_what_it_cannot_report():
    _thread()

    output, _writes = _run()

    assert "only reported with --apply" in output


@pytest.mark.parametrize(
    "raw,snippet",
    [
        pytest.param(
            b"From: bob@example.com\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
            b"--b\r\nContent-Type: text/plain\r\n\r\nhello\r\n"
            b"--b\r\nContent-Type: application/pdf\r\n"
            b"Content-Disposition: attachment; filename=a.pdf\r\n\r\n"
            + b"x" * 10_000
            + b"\r\n--b--\r\n",
            "hello",
            id="attachment",
        ),
        pytest.param(b"From: bob@example.com\r\n\r\n", "", id="empty-body"),
    ],
)
def test_the_snippet_is_derived_again(raw, snippet):
    thread, _message = _thread(raw=raw)
    models.Thread.objects.filter(id=thread.id).update(snippet="old")
    parsed = parse_email(raw, extensions=True, body_values=False)

    output, _writes = _run("--apply")

    thread.refresh_from_db()
    assert thread.snippet == message_snippet(parsed) == snippet
    assert f"thread snippet: 1 ({thread.id})" in output


def test_an_unreadable_latest_message_keeps_the_snippet():
    thread, message = _thread()
    models.Thread.objects.filter(id=thread.id).update(snippet="old")

    with patch.object(models.Blob, "get_content", side_effect=OSError("down")):
        output, _writes = _run("--apply")

    thread.refresh_from_db()
    assert thread.snippet == "old"
    assert f"unreadable blob: 1 ({message.id})" in output
    assert "thread snippet" not in output


def test_the_snippet_of_an_older_message_is_not_taken():
    """The latest message did not parse: the one before it is not its
    snippet."""
    thread, _first = _thread()
    latest = factories.MessageFactory(
        thread=thread,
        raw_mime=b"From: a@x\r\nX-Big: " + b"a" * 200_000 + b"\r\n\r\n",
        is_sender=False,
    )
    thread.update_stats()
    models.Thread.objects.filter(id=thread.id).update(snippet="old")

    output, _writes = _run("--apply")

    thread.refresh_from_db()
    assert thread.snippet == "old"
    assert f"unparseable: 1 ({latest.id})" in output


@pytest.mark.parametrize("value", ["-1", "nan", "inf"])
def test_sleep_must_be_a_number_of_seconds(value):
    _thread()

    with pytest.raises(CommandError, match="--sleep"):
        _run("--apply", "--sleep", value)

    assert models.Correspondent.objects.filter(name=_OLD_NAME).exists()


def test_sleep_pauses_after_each_batch():
    _thread()
    _thread()

    with patch("core.management.commands.reparse_messages.time.sleep") as sleep:
        _run("--batch-size", "1", "--sleep", "0.5")

    assert sleep.call_args_list == [call(0.5), call(0.5)]
