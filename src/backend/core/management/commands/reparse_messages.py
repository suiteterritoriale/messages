"""Bring what is derived from stored messages up to date with the parser.

Values derived from a message are computed when it is delivered. After a
parser change, this reparses stored messages and compares. Dry run unless
``--apply``; then only what differs is written, field by field, a thread
and its messages in one transaction. A dry run derives the thread fields
from the stored messages and correspondents: the thread changes that follow
from a message or correspondent change (``has_attachments``, ``sender_names``) are
only reported with ``--apply``.

Rewritten:

- ``Correspondent.name``, as a parsed name now reads
  (``jmap_email.clean_display_name``), or none when nothing is left of it:
  a correspondent is never named after its address. One is shared by every
  message of its mailbox and keeps the first name seen, so it is cleaned as
  stored, not reparsed. Done first, so the threads pick it up.
- ``Message.subject`` and ``Message.has_attachments``, for messages we
  received. A message written here keeps what its draft set.
- ``Thread.subject``, while it is the old subject of one of its messages:
  a split or an edited draft sets it on purpose.
- The fields ``Thread.update_stats`` derives (``snippet``, ``sender_names``,
  ``has_attachments``, ...), with the thread row locked.
- ``Message.postmark["widget-referer"]``, copied from the
  ``X-StMsg-Widget-Referer`` header the widget wrote before it moved there.
  Only reported for a message with no channel: one from a deleted widget
  channel cannot be told from mail received over SMTP, where the header is
  the sender's.
- The search index of each thread with a message reparsed: what is shown
  of a body (and so indexed) may have changed with nothing above.

Reported only: messages that no longer parse, received or imported ones whose
headers SMTP would now refuse (a folded first line aside: stored, it is
under our Received header), and those whose Message-ID, date, sender or
recipients now read otherwise.
Threading, dedup and delivery state hang on these. Also counted: received
messages repeating a Content-Type, a Content-Transfer-Encoding or a
boundary, which only ``/submit/`` refuses, and messages with an attachment
shown unnamed although its headers write a name the parser does not read,
and correspondents whose address is now refused: a draft to them answers 400
until the address is removed from it.

Never recomputed: the verdicts in ``Message.postmark``. It records the
authentication and spam verdicts made at delivery, against that day's DNS
and the connecting server. Checked again, a DKIM key since rotated or
revoked fails a message that passed, and SPF has no connecting server to
check.

The counts so far are printed every 100000 threads, then at the end.

Usage:
    python manage.py reparse_messages                  # dry run, 10000 threads
    python manage.py reparse_messages --apply --limit 0 --concurrency 8  # all
    python manage.py reparse_messages --resume-from <thread id>
    python manage.py reparse_messages --apply --before 2026-07-01 --max-blob-size 20
"""

import datetime
import logging
import math
import time
import uuid
from collections import Counter, defaultdict
from concurrent.futures import ThreadPoolExecutor

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
from django.db import transaction
from django.db.models import Q

from jmap_email import (
    UNSAFE_NAME_CHARACTERS,
    clean_display_name,
    find_header,
    first_msgid,
    is_valid_addr_spec,
    parse_email,
    sent_at_to_datetime,
    single_from_address,
)

from core import models
from core.enums import BlobStorageLocationChoices, ChannelTypes
from core.mda.addresses import UNKNOWN_SENDER, ascii_lower
from core.mda.inbound_create import stored_subject
from core.mda.refusal import header_refusal, mime_header_refusal
from core.mda.utils import message_snippet
from core.services.search.coalescer import enqueue_thread_reindex

logger = logging.getLogger(__name__)

# Threads between two prints of the counts so far.
_REPORT_EVERY = 100_000

# What ``clean_display_name`` changes, but spaces at either end. PostgreSQL
# text holds no NUL, so the class leaves it out.
_UNSAFE_NAME_REGEX = "[\t" + UNSAFE_NAME_CHARACTERS.replace("\x00", "") + "]"
_RECIPIENT_FIELDS = {
    models.MessageRecipientTypeChoices.TO: "to",
    models.MessageRecipientTypeChoices.CC: "cc",
    models.MessageRecipientTypeChoices.BCC: "bcc",
}


class _Report:
    """Counts per category, and a few ids of each."""

    def __init__(self, examples):
        self.counts = Counter()
        self.ids = defaultdict(list)
        self.examples = examples

    def add(self, category, item_id):
        """Count one item."""
        self.counts[category] += 1
        if len(self.ids[category]) < self.examples:
            self.ids[category].append(str(item_id))

    def lines(self):
        """One line per category."""
        for category in sorted(self.counts):
            ids = ", ".join(self.ids[category])
            yield f"{category}: {self.counts[category]} ({ids})"


def _parse(message):
    """``(parsed, error)`` for one message. Runs on the worker pool, so it
    must not touch the ORM: ``_load_content`` has fetched what PostgreSQL
    holds; object storage reads are thread-safe."""
    try:
        raw = message.blob.get_content()
    except Exception as exc:  # pylint: disable=broad-exception-caught
        return None, exc
    return parse_email(raw, extensions=True, body_values=False), None


def _load_content(chunk):
    """Fetch the PostgreSQL-held bytes of the chunk, on the main thread."""
    pending = defaultdict(list)
    for message in chunk:
        if message.blob.storage_location == BlobStorageLocationChoices.POSTGRES:
            pending[message.blob_id].append(message.blob)
    for blob_id, raw_content in models.Blob.objects.filter(id__in=pending).values_list(
        "id", "raw_content"
    ):
        for blob in pending[blob_id]:
            blob.raw_content = raw_content


def _parsed_recipients(parsed):
    return {
        (kind, ascii_lower(entry["email"]))
        for kind, field in _RECIPIENT_FIELDS.items()
        for entry in parsed.get(field) or []
    }


def _unread_name(attachment):
    """Whether an attachment is unnamed while its headers mention a name."""
    return attachment["name"] is None and any(
        field["name"].lower() in ("content-disposition", "content-type")
        and "name" in field["value"].lower()
        for field in attachment["headers"]
    )


def _widget_referer(message, parsed):
    """The Referer a message holds as a header and not yet in ``postmark``,
    else None."""
    if (message.postmark or {}).get("widget-referer"):
        return None
    return find_header(parsed, "X-StMsg-Widget-Referer") or None


class Command(BaseCommand):
    """Reparse stored messages and update what is derived from them."""

    help = "Reparse stored messages; report, and with --apply update, what differs."

    def add_arguments(self, parser):
        parser.add_argument("--apply", action="store_true", help="Write the changes.")
        parser.add_argument(
            "--limit",
            type=int,
            default=10000,
            help="Max threads to process this run, 0 for all (default: 10000).",
        )
        parser.add_argument(
            "--batch-size",
            type=int,
            default=100,
            help="Threads read per page (default: 100).",
        )
        parser.add_argument(
            "--concurrency",
            type=int,
            default=1,
            help=(
                "Blob reads to overlap (default: 1). Raise to 8-16 when blobs "
                "live in object storage."
            ),
        )
        parser.add_argument(
            "--resume-from",
            type=str,
            default=None,
            help="Thread id printed by a previous run; start after it.",
        )
        parser.add_argument(
            "--before",
            type=str,
            default=None,
            help=(
                "Only threads created before this ISO date or datetime (UTC "
                "when it has no offset)."
            ),
        )
        parser.add_argument(
            "--max-blob-size",
            type=int,
            default=0,
            help=(
                "Skip messages whose blob exceeds this size in MB (default: 0, "
                "no limit), and the threads whose latest message is one."
            ),
        )
        parser.add_argument(
            "--sleep",
            type=float,
            default=0.0,
            help="Seconds to pause between batches (default: 0).",
        )
        parser.add_argument(
            "--examples",
            type=int,
            default=5,
            help="Ids listed per category (default: 5).",
        )

    def handle(self, *args, **options):
        apply = options["apply"]
        limit = options["limit"]
        batch_size = options["batch_size"]
        concurrency = options["concurrency"]
        if limit < 0:
            raise CommandError("--limit must be >= 0")
        if min(batch_size, concurrency) < 1:
            raise CommandError("--batch-size and --concurrency must be >= 1")
        if not math.isfinite(options["sleep"]) or options["sleep"] < 0:
            raise CommandError("--sleep must be a number of seconds >= 0")
        last_id = None
        if options["resume_from"]:
            try:
                last_id = uuid.UUID(options["resume_from"])
            except ValueError as exc:
                raise CommandError("--resume-from is not a thread id") from exc
        all_threads = models.Thread.objects.order_by("id")
        if options["before"]:
            try:
                before = datetime.datetime.fromisoformat(options["before"])
            except ValueError as exc:
                raise CommandError("--before is not an ISO date or datetime") from exc
            if before.tzinfo is None:
                before = before.replace(tzinfo=datetime.UTC)
            all_threads = all_threads.filter(created_at__lt=before)
        max_blob_size = options["max_blob_size"] * 1024 * 1024

        report = _Report(options["examples"])
        self._clean_correspondent_names(report, apply)
        self._report_invalid_correspondent_emails(report)

        done = 0
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            while not limit or done < limit:
                threads = all_threads
                if last_id is not None:
                    threads = threads.filter(id__gt=last_id)
                size = min(batch_size, limit - done) if limit else batch_size
                batch = list(threads[:size])
                if not batch:
                    break
                # Not deferred: each commit queues its threads for reindexing,
                # so a run killed midway loses none.
                self._process(batch, pool, concurrency, max_blob_size, report, apply)
                done += len(batch)
                last_id = batch[-1].id
                # Flushed, so a run killed midway can be resumed.
                self.stdout.write(f"{done} threads, resume-from: {last_id}")
                if done // _REPORT_EVERY > (done - len(batch)) // _REPORT_EVERY:
                    for line in report.lines():
                        self.stdout.write(line)
                self.stdout.flush()
                if options["sleep"]:
                    time.sleep(options["sleep"])

        self.stdout.write(f"{'Applied' if apply else 'Dry run'}: {done} threads")
        if not apply:
            self.stdout.write(
                "Thread fields that follow from a message or correspondent change "
                "are only reported with --apply."
            )
        for line in report.lines():
            self.stdout.write(line)
        if last_id is not None:
            self.stdout.write(f"resume-from: {last_id}")

    @staticmethod
    def _clean_correspondent_names(report, apply):
        """Bring stored names to what the parser now gives."""
        correspondents = models.Correspondent.objects.filter(
            name__regex=_UNSAFE_NAME_REGEX
        ).only("id", "name")
        for correspondent in correspondents.iterator(chunk_size=1000):
            cleaned = clean_display_name(correspondent.name) or None
            if cleaned == correspondent.name:
                continue
            report.add("correspondent name", correspondent.id)
            if apply:
                # Not save(): it validates the email too, which a correspondent
                # stored under older address rules can fail.
                models.Correspondent.objects.filter(id=correspondent.id).update(
                    name=cleaned
                )

    @staticmethod
    def _report_invalid_correspondent_emails(report):
        """Correspondents whose address is now refused (an encoded-word
        marker): a draft to one of them answers 400."""
        correspondents = models.Correspondent.objects.filter(
            Q(email__contains="=?") | Q(email__contains="?=")
        ).only("id", "email")
        for correspondent in correspondents.iterator(chunk_size=1000):
            if not is_valid_addr_spec(correspondent.email):
                report.add("correspondent email no longer valid", correspondent.id)

    def _process(self, batch, pool, concurrency, max_blob_size, report, apply):
        messages = list(
            models.Message.objects.filter(
                thread__in=batch, is_draft=False, blob__isnull=False
            )
            .select_related("blob", "sender", "channel")
            .defer("blob__raw_content")
            .order_by("thread_id", "created_at", "id")
        )
        recipients = defaultdict(set)
        for message_id, kind, email in models.MessageRecipient.objects.filter(
            message__in=messages
        ).values_list("message_id", "type", "correspondent__email"):
            recipients[message_id].add((kind, ascii_lower(email)))

        # Per thread: its latest visible message that parsed, with the
        # snippet of that parse, the subjects that changed, and the message
        # fields to write, saved with the thread.
        latest = {}
        renamed = defaultdict(dict)
        writes = defaultdict(list)
        reparsed = set()
        oversized = set()
        if max_blob_size:
            for message in messages:
                if message.blob.size > max_blob_size:
                    oversized.add(message.id)
                    report.add("skipped: large blob", message.id)
        to_parse = [message for message in messages if message.id not in oversized]
        for start in range(0, len(to_parse), concurrency):
            chunk = to_parse[start : start + concurrency]
            _load_content(chunk)
            for message, (parsed, error) in zip(
                chunk, pool.map(_parse, chunk), strict=True
            ):
                if error is not None:
                    report.add("unreadable blob", message.id)
                elif parsed is None:
                    report.add("unparseable", message.id)
                else:
                    reparsed.add(message.thread_id)
                    fields = self._check(message, parsed, recipients, report, renamed)
                    if fields:
                        writes[message.thread_id].append((message, fields))
                    if not message.is_trashed:
                        latest[message.thread_id] = (message, message_snippet(parsed))
                message.blob.__dict__.pop("raw_content", None)

        last_visible = {m.thread_id: m.id for m in messages if not m.is_trashed}
        for thread in batch:
            # update_stats could read that blob for the snippet. The subject
            # is still renamed: a later run no longer sees the old one.
            stats = last_visible.get(thread.id) not in oversized
            if not stats:
                report.add("thread stats skipped: large latest blob", thread.id)
            source, snippet = latest.get(thread.id, (None, None))
            if apply:
                try:
                    changed = self._apply(
                        thread.id,
                        writes[thread.id],
                        (source, snippet, renamed[thread.id], stats),
                        thread.id in reparsed,
                        report,
                    )
                except Exception:  # pylint: disable=broad-exception-caught
                    # Rolled back, the next threads go on: a run takes it
                    # again.
                    logger.exception("Thread %s not updated", thread.id)
                    report.add("error, not updated", thread.id)
                    changed = []
            else:
                changed = self._refresh(
                    thread, source, snippet, renamed[thread.id], stats
                )
            for field in changed:
                report.add(f"thread {field}", thread.id)

    @classmethod
    def _apply(cls, thread_id, writes, refresh, reindex, report):
        """Write the message fields of one thread, then its own; return
        the thread fields changed. ``refresh`` holds the arguments of
        ``_refresh`` after the thread."""
        # The messages and their thread change together: a run killed
        # between the two would leave a thread subject no run renames.
        with transaction.atomic():
            locked = models.Thread.objects.select_for_update().get(id=thread_id)
            # A split since the read moved them: the next run sees them in
            # their new thread, with its subject.
            here = set(
                locked.messages.filter(
                    id__in=[message.id for message, _ in writes]
                ).values_list("id", flat=True)
            )
            for message, fields in writes:
                if message.id not in here:
                    report.add("moved to another thread, kept", message.id)
                    continue
                if "postmark" in fields:
                    # Into the postmark as it is now, not as read before
                    # parsing: another writer may have changed it.
                    current = (
                        models.Message.objects.select_for_update()
                        .values_list("postmark", flat=True)
                        .get(id=message.id)
                    )
                    message.postmark = {
                        **(current or {}),
                        "widget-referer": message.postmark["widget-referer"],
                    }
                # Not save(): it validates every field and may date the
                # bin or the archive, which reparsing does not change.
                models.Message.objects.filter(id=message.id).update(
                    **{field: getattr(message, field) for field in fields}
                )
            changed = cls._refresh(locked, *refresh)
            if changed:
                locked.save(update_fields=changed)
            if reindex and settings.OPENSEARCH_INDEX_THREADS:
                transaction.on_commit(lambda: enqueue_thread_reindex(thread_id))
        return changed

    @staticmethod
    def _check(message, parsed, recipients, report, renamed):
        """Compare one message with its new parse; set on the instance what
        is ours to update, and return those fields."""
        refusal = header_refusal(
            parsed, accepted=frozenset(settings.MESSAGES_INBOUND_ACCEPTED_DEFECTS)
        )
        if refusal is not None and not message.is_sender:
            report.add(f"would be refused: {refusal['reason']}", message.id)
        # Refused by /submit/ even when the repeated values are the same,
        # which inbound accepts: counted to decide whether inbound should
        # refuse those too.
        repeated = mime_header_refusal(parsed)
        if repeated is not None and not message.is_sender:
            report.add(f"received, {repeated['detail']}", message.id)
        if any(_unread_name(a) for a in parsed.get("attachments") or []):
            report.add("attachment name not read", message.id)

        new = {
            "subject": stored_subject(parsed),
            "has_attachments": bool(parsed.get("attachments")),
        }
        changed = [
            field for field, value in new.items() if getattr(message, field) != value
        ]
        fields = []
        if changed and message.is_sender:
            for field in changed:
                report.add(f"message {field} (sent, kept)", message.id)
        elif changed:
            if "subject" in changed:
                renamed[message.thread_id][message.subject] = new["subject"]
            for field in changed:
                report.add(f"message {field}", message.id)
                setattr(message, field, new[field])
            fields += changed

        # Only for messages from a widget channel: we wrote their headers. In
        # other mail the header could be the sender's.
        referer = _widget_referer(message, parsed)
        if referer and message.channel is None:
            report.add("widget-referer header kept: no channel", message.id)
        elif referer and message.channel.type == ChannelTypes.WIDGET:
            report.add("message widget-referer", message.id)
            message.postmark = {**(message.postmark or {}), "widget-referer": referer}
            fields.append("postmark")

        if (first_msgid(parsed.get("messageId")) or None) != message.mime_id:
            report.add("differs, kept: Message-ID", message.id)
        sent_at = sent_at_to_datetime(parsed.get("sentAt"))
        if sent_at is not None and sent_at != message.sent_at:
            report.add("differs, kept: date", message.id)
        sender = single_from_address(parsed)
        sender_email = sender["email"] if sender else UNKNOWN_SENDER
        if ascii_lower(sender_email) != ascii_lower(message.sender.email):
            report.add("differs, kept: sender", message.id)
        if (
            not message.is_sender
            and _parsed_recipients(parsed) != recipients[message.id]
        ):
            report.add("differs, kept: recipients", message.id)
        return fields

    @staticmethod
    def _refresh(thread, source, snippet, renamed, stats):
        """Recompute the thread on the instance, its stats too when
        ``stats``; return the fields changed.

        The snippet is replaced only when ``source``, the message it was
        derived from here, is still the latest visible one: an unreadable
        latest message keeps the stored snippet.
        """
        before = {
            field: getattr(thread, field)
            for field in ("subject", *models.Thread.STATS_FIELDS)
        }
        if thread.subject in renamed:
            thread.subject = renamed[thread.subject]
        if stats:
            thread.update_stats(save=False)
            # The message update_stats takes the snippet from.
            latest_id = (
                thread.messages.filter(is_draft=False, is_trashed=False)
                .order_by("-created_at", "-id")
                .values_list("id", flat=True)
                .first()
            )
            if source is not None and source.id == latest_id:
                thread.snippet = snippet
        return [
            field for field, value in before.items() if getattr(thread, field) != value
        ]
