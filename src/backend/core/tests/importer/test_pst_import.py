"""Tests for PST file import functionality."""

# pylint: disable=redefined-outer-name, unused-argument, no-value-for-parameter
# pylint: disable=too-many-lines, too-many-arguments, broad-exception-caught

import email
import email.policy
import email.utils
import logging
import struct
import zlib
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

import pypff
import pytest
from jmap_email import InvalidAddressError, parse_email

from core.mda.addresses import UNKNOWN_SENDER
from core.services.importer.pst import (
    _RECORD_TIME_ATTRS,
    _SENT_TIME_ATTRS,
    FLAG_STATUS_FOLLOWUP,
    FOLDER_TYPE_DELETED,
    FOLDER_TYPE_OUTBOX,
    FOLDER_TYPE_SENT,
    MAX_FOLDER_DEPTH,
    MSGFLAG_READ,
    MSGFLAG_UNSENT,
    PR_ADDRTYPE,
    PR_ATTACH_CONTENT_ID,
    PR_ATTACH_FILENAME,
    PR_ATTACH_LONG_FILENAME,
    PR_ATTACH_METHOD,
    PR_ATTACH_MIME_TAG,
    PR_CONTAINER_CLASS,
    PR_DISPLAY_NAME,
    PR_EMAIL_ADDRESS,
    PR_ENTRYID,
    PR_FLAG_STATUS,
    PR_INTERNET_MESSAGE_ID,
    PR_MESSAGE_CODEPAGE,
    PR_MESSAGE_FLAGS,
    PR_RCVD_REPRESENTING_EMAIL_ADDRESS,
    PR_RCVD_REPRESENTING_SMTP_ADDRESS,
    PR_RECEIVED_BY_EMAIL_ADDRESS,
    PR_RECEIVED_BY_SMTP_ADDRESS,
    PR_RECIPIENT_TYPE,
    PR_RTF_COMPRESSED,
    PR_SENDER_ADDRTYPE,
    PR_SENDER_EMAIL_ADDRESS,
    PR_SENDER_ENTRYID,
    PR_SENDER_NAME,
    PR_SENDER_SMTP_ADDRESS,
    PR_SENT_REPRESENTING_ADDRTYPE,
    PR_SENT_REPRESENTING_EMAIL_ADDRESS,
    PR_SENT_REPRESENTING_ENTRYID,
    PR_SENT_REPRESENTING_NAME,
    PR_SENT_REPRESENTING_SMTP_ADDRESS,
    PR_SMTP_ADDRESS,
    PT_STRING8,
    RTF_BODY_FILENAME,
    OversizedAttachmentError,
    PSTFileUnreadableError,
    X500Map,
    _collect_pst_plan,
    _decapsulate,
    _decode_html_bytes,
    _decompress_rtf,
    _extract_recipients_from_mapi,
    _extract_sender_from_mapi,
    _get_message_timestamp,
    _mapi_address,
    _one_off_address,
    _reconstruct_plan_item,
    assert_pst_readable,
    count_pst_messages,
    get_mapi_property,
    get_mapi_property_data,
    get_mapi_property_string,
    reconstruct_eml,
    sanitize_folder_name,
    walk_pst_messages,
)

pytestmark = pytest.mark.django_db

# Outlook's display copies of To/Cc/Bcc. The importer does not read them: they
# hold display names. Defined here to show that.
PR_DISPLAY_BCC = 0x0E02
PR_DISPLAY_CC = 0x0E03
PR_DISPLAY_TO = 0x0E04

# Who created and last changed the item: the importer does not read them, as
# the last modifier can be the mailbox owner.
PR_CREATOR_SMTP_ADDRESS = 0x5D0A
PR_LAST_MODIFIER_SMTP_ADDRESS = 0x5D0B


def test_get_message_timestamp_normalizes_naive_to_utc():
    """Naive pypff datetimes are made tz-aware, so the chronological plan sort
    never raises comparing a mix of naive and aware timestamps (C4)."""
    naive_msg = Mock(delivery_time=datetime(2020, 1, 1, 12, 0), client_submit_time=None)
    aware_msg = Mock(
        delivery_time=datetime(2021, 1, 1, 12, 0, tzinfo=timezone.utc),
        client_submit_time=None,
    )
    t_naive = _get_message_timestamp(naive_msg)
    t_aware = _get_message_timestamp(aware_msg)
    assert t_naive.tzinfo is not None
    assert t_aware.tzinfo is not None
    # The pre-fix bug raised TypeError comparing naive vs aware here.
    assert t_naive < t_aware


def test_get_message_timestamp_record_times_only_when_asked():
    """By default only the sent times count (they order the plan); the record's
    creation then modification time are used only when explicitly requested.
    Anything that isn't a datetime is skipped."""
    created = datetime(2019, 3, 1, tzinfo=timezone.utc)
    modified = datetime(2019, 4, 1, tzinfo=timezone.utc)
    all_attrs = _SENT_TIME_ATTRS + _RECORD_TIME_ATTRS
    record_only = _make_message(creation_time=created, modification_time=modified)

    assert _get_message_timestamp(record_only) is None
    assert _get_message_timestamp(record_only, all_attrs) == created
    assert (
        _get_message_timestamp(_make_message(modification_time=modified), all_attrs)
        == modified
    )
    assert _get_message_timestamp(_make_message(), all_attrs) is None


def _make_mapi_entry(entry_type, data=None, data_as_string=None, data_as_integer=None):
    """Helper to create a mock MAPI property entry."""
    entry = Mock()
    entry.entry_type = entry_type
    entry.data = data
    if data_as_string is not None:
        entry.data_as_string = data_as_string
    else:
        entry.data_as_string = Mock(side_effect=Exception("no string"))
    if data_as_integer is not None:
        entry.data_as_integer = data_as_integer
    else:
        entry.data_as_integer = Mock(side_effect=Exception("no integer"))
    return entry


def _lzfu(tokens, raw_size=None, crc=None, end=True, cut=0):
    """A compressed RTF body (MS-OXRTFCP). ``tokens`` are literal bytes and
    ``(offset, length)`` references into the dictionary; ``cut`` bytes are
    dropped from the end of the stream before its CRC is taken."""
    flat = []
    for token in tokens:
        if isinstance(token, bytes):
            flat.extend(token[i : i + 1] for i in range(len(token)))
        else:
            flat.append(token)
    size = sum(len(t) if isinstance(t, bytes) else t[1] for t in flat)
    if end:
        flat.append(((207 + size) % 4096, 2))
    stream = b""
    for i in range(0, len(flat), 8):
        chunk = flat[i : i + 8]
        control = sum(1 << j for j, t in enumerate(chunk) if isinstance(t, tuple))
        stream += bytes([control])
        for token in chunk:
            if isinstance(token, bytes):
                stream += token
            else:
                stream += struct.pack(">H", token[0] << 4 | (token[1] - 2))
    stream = stream[: len(stream) - cut]
    if crc is None:
        crc = zlib.crc32(stream, 0xFFFFFFFF) ^ 0xFFFFFFFF
    header = struct.pack(
        "<4I",
        len(stream) + 12,
        size if raw_size is None else raw_size,
        0x75465A4C,
        crc,
    )
    return header + stream


def _mela(rtf, raw_size=None):
    """An uncompressed RTF body, by default with RAWSIZE as the writer of
    sample.pst sets it."""
    raw_size = len(rtf) + 12 if raw_size is None else raw_size
    return struct.pack("<4I", len(rtf) + 12, raw_size, 0x414C454D, 0) + rtf


def _one_off(name, address_type, address, unicode=True):
    """A one-off EntryID (MS-OXCDATA 2.2.5.1)."""
    encoding = "utf-16-le" if unicode else "latin-1"
    strings = "".join(f"{s}\x00" for s in (name, address_type, address))
    return (
        b"\x00\x00\x00\x00"
        + bytes.fromhex("812b1fa4bea310199d6e00dd010f5402")
        + b"\x00\x00"
        + (b"\x00\x80" if unicode else b"\x00\x00")
        + strings.encode(encoding)
    )


def _make_record_set(entries):
    """Helper to create a mock record set."""
    rs = Mock(spec=pypff.record_set)
    rs.get_number_of_entries.return_value = len(entries)
    rs.get_entry = lambda idx: entries[idx]
    return rs


def _set_sender_name(msg, name):
    """Give a mock message PR_SENDER_NAME, which libpff's ``sender_name``
    reads too."""
    record_sets = [msg.get_record_set(i) for i in range(msg.number_of_record_sets)]
    record_sets.append(
        _make_record_set([_make_mapi_entry(PR_SENDER_NAME, data_as_string=name)])
    )
    msg.sender_name = name
    msg.number_of_record_sets = len(record_sets)
    msg.get_record_set = lambda idx: record_sets[idx]


def _make_item_with_properties(properties):
    """Helper to create a mock item with MAPI properties.

    properties: list of (entry_type, kwargs_for_make_mapi_entry)
    """
    entries = [_make_mapi_entry(et, **kwargs) for et, kwargs in properties]
    rs = _make_record_set(entries)
    item = Mock()
    item.number_of_record_sets = 1
    item.get_record_set = lambda idx: rs
    return item


def _make_recipient(display_name, email_addr, recip_type=1, addr_type="SMTP"):
    """Helper to create a mock row of the recipient table (no address property
    when ``email_addr`` is None)."""
    entries = [
        _make_mapi_entry(PR_DISPLAY_NAME, data_as_string=display_name),
        _make_mapi_entry(PR_RECIPIENT_TYPE, data_as_integer=recip_type),
        _make_mapi_entry(PR_ADDRTYPE, data_as_string=addr_type),
    ]
    if email_addr is not None:
        entries.append(_make_mapi_entry(PR_EMAIL_ADDRESS, data_as_string=email_addr))
    return _make_record_set(entries)


def _make_recipient_table(rows):
    """Helper to create a mock ``message.recipients``: one record set a row."""
    table = Mock(spec=pypff.recipients)
    table.number_of_recipients = len(rows)
    table.get_recipient = lambda i: rows[i]
    return table


def _message_with_recipients(rows):
    """A bare mock message whose recipient table holds ``rows``."""
    msg = Mock(spec=pypff.message)
    msg.recipients = _make_recipient_table(rows)
    return msg


def _make_message(
    subject="Test Subject",
    sender_name="sender@example.com",
    transport_headers=None,
    plain_text_body="Test body",
    html_body=None,
    delivery_time=None,
    client_submit_time=None,
    creation_time=None,
    modification_time=None,
    num_attachments=0,
    attachments=None,
    message_flags=0,
    flag_status=None,
    recipients=None,
    sender_mapi_entries=None,
):
    """Helper to create a mock pypff message."""
    msg = Mock()
    msg.subject = subject
    msg.sender_name = sender_name
    msg.transport_headers = transport_headers
    msg.plain_text_body = plain_text_body
    msg.html_body = html_body
    msg.delivery_time = delivery_time
    msg.client_submit_time = client_submit_time
    msg.creation_time = creation_time
    msg.modification_time = modification_time
    msg.number_of_attachments = num_attachments

    if attachments:
        msg.get_attachment = lambda i: attachments[i]
    else:
        msg.get_attachment = Mock(side_effect=Exception("no attachments"))

    # libpff gives None for a message without a recipient table.
    msg.recipients = _make_recipient_table(recipients) if recipients else None

    # Add MAPI properties for message flags and optional sender properties
    entries = [_make_mapi_entry(PR_MESSAGE_FLAGS, data_as_integer=message_flags)]
    if flag_status is not None:
        entries.append(_make_mapi_entry(PR_FLAG_STATUS, data_as_integer=flag_status))
    if sender_mapi_entries:
        entries.extend(sender_mapi_entries)
    if sender_name is not None:
        entries.append(_make_mapi_entry(PR_SENDER_NAME, data_as_string=sender_name))
    rs = _make_record_set(entries)
    msg.number_of_record_sets = 1
    msg.get_record_set = lambda idx: rs

    return msg


def _make_attachment(
    data=b"data",
    long_filename="file.dat",
    short_filename=None,
    mime_type=None,
    content_id=None,
    attach_method=1,
):
    """Helper to create a mock pypff attachment."""
    att = Mock()
    att.get_size.return_value = len(data)
    att.read_buffer.return_value = data

    # MAPI properties for attachment
    entries = []
    if long_filename:
        entries.append(
            _make_mapi_entry(PR_ATTACH_LONG_FILENAME, data_as_string=long_filename)
        )
    if short_filename:
        entries.append(
            _make_mapi_entry(PR_ATTACH_FILENAME, data_as_string=short_filename)
        )
    if mime_type:
        entries.append(_make_mapi_entry(PR_ATTACH_MIME_TAG, data_as_string=mime_type))
    if content_id:
        entries.append(
            _make_mapi_entry(PR_ATTACH_CONTENT_ID, data_as_string=content_id)
        )
    entries.append(_make_mapi_entry(PR_ATTACH_METHOD, data_as_integer=attach_method))

    if entries:
        rs = _make_record_set(entries)
        att.number_of_record_sets = 1
        att.get_record_set = lambda idx: rs
    else:
        att.number_of_record_sets = 0
        att.get_record_set = Mock(side_effect=Exception("no record sets"))

    return att


def _make_folder(
    name="TestFolder",
    messages=None,
    subfolders=None,
    container_class=None,
    folder_id=None,
):
    """Helper to create a mock pypff folder."""
    folder = Mock()
    folder.name = name
    folder.get_identifier = Mock(return_value=folder_id)
    messages = messages or []
    subfolders = subfolders or []
    folder.number_of_sub_messages = len(messages)
    folder.number_of_sub_folders = len(subfolders)
    folder.get_sub_message = lambda i: messages[i]
    folder.get_sub_folder = lambda i: subfolders[i]

    # Set up MAPI properties
    entries = []
    if container_class is not None:
        entries.append(
            _make_mapi_entry(PR_CONTAINER_CLASS, data_as_string=container_class)
        )

    if entries:
        rs = _make_record_set(entries)
        folder.number_of_record_sets = 1
        folder.get_record_set = lambda idx: rs
    else:
        folder.number_of_record_sets = 0
        folder.get_record_set = Mock(side_effect=Exception("no record sets"))

    return folder


# --- reconstruct_eml tests ---


# pylint: disable=too-many-public-methods
class TestReconstructEml:
    """Tests for EML reconstruction from pypff messages."""

    def test_reconstruct_with_transport_headers(self):
        """Test EML reconstruction when transport_headers are present."""
        transport = (
            "From: sender@example.com\r\n"
            "To: recipient@example.com\r\n"
            "Subject: Test Message\r\n"
            "Date: Mon, 26 May 2025 10:00:00 +0000\r\n"
            "Message-ID: <test123@example.com>\r\n"
            "In-Reply-To: <parent@example.com>\r\n"
            "References: <parent@example.com>\r\n"
        )
        msg = _make_message(
            subject="Test Message",
            transport_headers=transport,
            plain_text_body="Hello world",
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        assert parsed["From"] == "sender@example.com"
        assert parsed["To"] == "recipient@example.com"
        assert parsed["Subject"] == "Test Message"
        assert parsed["Message-ID"] == "<test123@example.com>"
        assert parsed["In-Reply-To"] == "<parent@example.com>"
        assert parsed["References"] == "<parent@example.com>"
        # Check body content (may be base64 encoded in MIME)
        body_parts = list(parsed.walk())
        text_parts = [p for p in body_parts if p.get_content_type() == "text/plain"]
        assert len(text_parts) >= 1
        assert "Hello world" in text_parts[0].get_payload(decode=True).decode()

    def test_reconstruct_with_eai_address(self):
        """A non-ASCII local part (RFC 6530 EAI) is legal in an Exchange
        archive. The reconstructed .eml is stored in the user's own
        mailbox, never retransmitted over SMTP, so the composer must
        accept the address — refusing it would silently exclude the
        message from the import."""
        transport = (
            "From: José <josé@exemple.fr>\r\n"
            "To: recipient@example.com\r\n"
            "Subject: EAI sender\r\n"
            "Date: Mon, 26 May 2025 10:00:00 +0000\r\n"
        )
        msg = _make_message(
            subject="EAI sender",
            transport_headers=transport,
            plain_text_body="Hello EAI",
        )
        eml_bytes = reconstruct_eml(msg)

        assert "josé@exemple.fr".encode() in eml_bytes
        parsed = email.message_from_bytes(eml_bytes)
        text_parts = [p for p in parsed.walk() if p.get_content_type() == "text/plain"]
        assert "Hello EAI" in text_parts[0].get_payload(decode=True).decode()

    def test_reconstruct_preserves_rfc5322_date(self):
        """Test that RFC 5322 date from transport headers is preserved correctly."""
        transport = (
            "From: sender@example.com\r\nDate: Mon, 26 May 2025 10:00:00 +0000\r\n"
        )
        msg = _make_message(transport_headers=transport)
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        # The date should contain 2025, not the current year
        assert "2025" in parsed["Date"]

    def test_reconstruct_headers_without_date_use_delivery_time(self):
        """Transport headers lacking a Date fall back to the MAPI delivery time
        instead of the epoch."""
        msg = _make_message(
            transport_headers="From: sender@example.com\r\nSubject: No date\r\n",
            delivery_time=datetime(2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc
        )

    @pytest.mark.parametrize(
        "date_header",
        [
            # Parses, but in the future or outside the years 1-9999 in UTC.
            "Fri, 01 Jan 2099 00:00:00 +0000",
            "Fri, 31 Dec 9999 23:59:59 -0500",
            "9999-12-31T23:59:59-05:00",
            # Before year 100: no RFC 5322 form that reads back.
            "0050-01-01T00:00:00+00:00",
            "Mon, 26 May 2025 10:00:00 +2400",
            "Mon, 26 May 2025 25:00:00 +0000",
            "lundi 26 mai 2025",
            "Fri, 31 Dec 99999 23:59:59 +0000",
        ],
    )
    def test_reconstruct_unparseable_date_uses_delivery_time(self, date_header):
        """An unparseable Date in the transport headers falls back to the MAPI
        delivery time instead of failing the whole message."""
        msg = _make_message(
            transport_headers=f"From: sender@example.com\r\nDate: {date_header}\r\n",
            delivery_time=datetime(2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc
        )

    @pytest.mark.parametrize(
        ("date_header", "expected"),
        [
            ("2025-05-26T10:00:00+02:00", "Mon, 26 May 2025 10:00:00 +0200"),
            ("2025-05-26T10:00:00Z", "Mon, 26 May 2025 10:00:00 +0000"),
            ("2025-05-26T10:00:00", "Mon, 26 May 2025 10:00:00 +0000"),
            # An offset with seconds has no RFC 5322 form: written in UTC.
            ("2025-05-26T10:00:00+05:30:15", "Mon, 26 May 2025 04:29:45 +0000"),
        ],
    )
    def test_reconstruct_accepts_iso_date(self, date_header, expected):
        """An ISO 8601 Date (written by some exporters) is kept, not replaced by
        the MAPI fallback."""
        msg = _make_message(
            transport_headers=f"From: sender@example.com\r\nDate: {date_header}\r\n",
            delivery_time=datetime(2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["Date"] == expected

    def test_reconstruct_keeps_extreme_offset(self):
        """A Date with an offset past PostgreSQL's range is kept as written;
        inbound_create converts it to UTC."""
        msg = _make_message(
            transport_headers=(
                "From: sender@example.com\r\nDate: Mon, 26 May 2025 10:00:00 +1600\r\n"
            ),
            delivery_time=datetime(2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["Date"] == "Mon, 26 May 2025 10:00:00 +1600"

    def test_reconstruct_skips_a_future_mapi_time(self):
        """A future delivery time (crafted PST) is passed over for the next
        usable timestamp; with none usable, the epoch."""
        future = datetime(2099, 1, 1, tzinfo=timezone.utc)
        msg = _make_message(
            transport_headers=None,
            delivery_time=future,
            client_submit_time=datetime(2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))
        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            2024, 2, 3, 4, 5, 6, tzinfo=timezone.utc
        )

        msg = _make_message(transport_headers=None, delivery_time=future)
        parsed = email.message_from_bytes(reconstruct_eml(msg))
        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            1970, 1, 1, tzinfo=timezone.utc
        )

    def test_reconstruct_future_date_falls_back_to_received(self):
        """A future ``Date:`` with no usable MAPI time takes the topmost
        ``Received:`` date rather than the epoch, as the inbound step would."""
        future = datetime(2099, 1, 1, tzinfo=timezone.utc)
        msg = _make_message(
            transport_headers=(
                "Received: from relay.example.com (relay.example.com [192.0.2.1])\r\n"
                "\tby mx.example.org; Tue, 4 Mar 2025 10:20:30 +0100\r\n"
                "Received: from origin.example.com by relay.example.com;\r\n"
                " Tue, 4 Mar 2025 09:00:00 +0100\r\n"
                "From: sender@example.com\r\n"
                "Subject: Future\r\n"
                "Date: Thu, 1 Jan 2099 00:00:00 +0000\r\n"
            ),
            delivery_time=future,
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))
        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            2025, 3, 4, 9, 20, 30, tzinfo=timezone.utc
        )

    def test_reconstruct_without_sent_time_uses_creation_time(self):
        """A message with no delivery/submit time (e.g. a draft) is dated by the
        record's creation time instead of the epoch."""
        msg = _make_message(
            transport_headers=None,
            creation_time=datetime(2023, 7, 8, 9, 10, tzinfo=timezone.utc),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            2023, 7, 8, 9, 10, tzinfo=timezone.utc
        )

    def test_reconstruct_without_any_time_falls_back_to_epoch(self):
        """With no timestamp at all, the epoch keeps the message importable."""
        msg = _make_message(transport_headers=None)
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert email.utils.parsedate_to_datetime(parsed["Date"]) == datetime(
            1970, 1, 1, tzinfo=timezone.utc
        )

    def test_reconstruct_without_transport_headers(self):
        """Test EML reconstruction from MAPI properties (no transport_headers)."""
        msg = _make_message(
            subject="Draft Subject",
            sender_name="Draft Author",
            transport_headers=None,
            plain_text_body="Draft body",
            delivery_time=datetime(2025, 5, 26, 10, 0, 0, tzinfo=timezone.utc),
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_SENDER_SMTP_ADDRESS, data_as_string="draft-author@example.com"
                ),
            ],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        assert parsed["Subject"] == "Draft Subject"
        assert parsed["From"] == "Draft Author <draft-author@example.com>"
        body_parts = [p for p in parsed.walk() if p.get_content_type() == "text/plain"]
        assert "Draft body" in body_parts[0].get_payload(decode=True).decode()

    def test_reconstruct_uses_pr_internet_message_id_when_header_missing(self):
        """PR_INTERNET_MESSAGE_ID is the fallback when no header carries it."""
        msg = _make_message(
            transport_headers=None,
            plain_text_body="body",
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_INTERNET_MESSAGE_ID, data_as_string="<native@example.com>"
                ),
            ],
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="dest@example.com")
        parsed = email.message_from_bytes(eml_bytes)
        assert parsed["Message-ID"] == "<native@example.com>"

    def test_reconstruct_synthesizes_message_id_for_drafts(self):
        """Drafts without transport_headers nor native ID get a deterministic ID.

        Two reconstructions of the same message must produce the same value
        so the inbound dedup check skips re-imports.
        """
        kwargs = {
            "subject": "Draft",
            "sender_name": "author@example.com",
            "transport_headers": None,
            "plain_text_body": "Hello",
            "delivery_time": datetime(2025, 5, 26, 10, 0, 0, tzinfo=timezone.utc),
        }
        eml_a = reconstruct_eml(
            _make_message(**kwargs), recipient_email="dest@example.com"
        )
        eml_b = reconstruct_eml(
            _make_message(**kwargs), recipient_email="dest@example.com"
        )
        id_a = email.message_from_bytes(eml_a)["Message-ID"]
        id_b = email.message_from_bytes(eml_b)["Message-ID"]

        assert id_a == id_b
        assert id_a.startswith("<pst-synth-")
        assert id_a.endswith("@example.com>")

    def test_reconstruct_synthesized_ids_differ_for_distinct_messages(self):
        """Two different drafts must not collide on the synthesized Message-ID."""
        msg_a = _make_message(
            subject="A", transport_headers=None, plain_text_body="content A"
        )
        msg_b = _make_message(
            subject="B", transport_headers=None, plain_text_body="content B"
        )
        id_a = email.message_from_bytes(
            reconstruct_eml(msg_a, recipient_email="dest@example.com")
        )["Message-ID"]
        id_b = email.message_from_bytes(
            reconstruct_eml(msg_b, recipient_email="dest@example.com")
        )["Message-ID"]
        assert id_a != id_b

    def test_reconstruct_with_mapi_sender_email(self):
        """Test sender extraction from MAPI properties instead of sender_name."""
        sender_entries = [
            _make_mapi_entry(
                PR_SENDER_EMAIL_ADDRESS, data_as_string="real@example.com"
            ),
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="SMTP"),
        ]
        msg = _make_message(
            sender_name="John Doe",
            transport_headers=None,
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        assert "real@example.com" in parsed["From"]
        assert "John Doe" in parsed["From"]

    def test_reconstruct_with_exchange_ex_sender(self):
        """Test sender extraction with Exchange EX address type."""
        sender_entries = [
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="EX"),
            _make_mapi_entry(
                PR_SENDER_EMAIL_ADDRESS,
                data_as_string="/O=ORG/OU=Group/cn=Recipients/cn=jsmith",
            ),
            _make_mapi_entry(
                PR_SENDER_SMTP_ADDRESS, data_as_string="jsmith@example.com"
            ),
        ]
        msg = _make_message(
            sender_name="John Smith",
            transport_headers=None,
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        # Should use SMTP address, not X.500 DN
        assert "jsmith@example.com" in parsed["From"]

    def test_reconstruct_with_mapi_recipients(self):
        """Test recipient extraction from MAPI recipient table."""
        recipients = [
            _make_recipient("Alice", "alice@example.com", recip_type=1),  # To
            _make_recipient("Bob", "bob@example.com", recip_type=2),  # Cc
            _make_recipient("Charlie", "charlie@example.com", recip_type=3),  # Bcc
        ]
        msg = _make_message(
            transport_headers=None,
            recipients=recipients,
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        assert "alice@example.com" in parsed["To"]
        assert "bob@example.com" in parsed["Cc"]
        # BCC is typically stripped from headers in MIME, but we set it
        assert "charlie@example.com" in parsed["Bcc"]

    def test_reconstruct_does_not_read_recipient_display_names(self):
        """A recipient known only by its display name is not imported, even
        when the name holds an address: whoever wrote the message chose it."""
        recipients = [
            _make_recipient("Jean DUPONT (jean.dupont@example.org)", None),
            _make_recipient("marie@example.org", None, recip_type=2),
            _make_recipient("Bob", "bob@example.org", recip_type=2),
        ]
        msg = _make_message(transport_headers=None, recipients=recipients)

        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["To"] is None
        assert parsed["Cc"] == "Bob <bob@example.org>"

    def test_reconstruct_repairs_outlook_display_form_in_address_property(self):
        """Outlook stores some one-off addresses as ``Name (addr)`` in the
        address property itself: that one is repaired."""
        recipients = [
            _make_recipient("", "Jean DUPONT (jean.dupont@example.org)"),
            _make_recipient("Marie", "'marie@example.org'", recip_type=2),
        ]
        msg = _make_message(transport_headers=None, recipients=recipients)

        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["To"] == "Jean DUPONT <jean.dupont@example.org>"
        assert parsed["Cc"] == "Marie <marie@example.org>"

    def test_reconstruct_unquotes_addresses_from_transport_headers(self):
        """A quoted address in the transport headers is composed bare."""
        msg = _make_message(
            transport_headers=(
                "From: sender@example.com\r\n"
                "To: 'jean.dupont@example.org'\r\n"
                "Date: Mon, 26 May 2025 10:00:00 +0000\r\n"
            ),
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["To"] == "jean.dupont@example.org"

    def test_reconstruct_with_ex_recipients(self):
        """Test recipient extraction with Exchange EX address type."""
        # Create a recipient with EX address and SMTP fallback
        entries = [
            _make_mapi_entry(PR_DISPLAY_NAME, data_as_string="Jane Doe"),
            _make_mapi_entry(
                PR_EMAIL_ADDRESS,
                data_as_string="/O=ORG/OU=Group/cn=Recipients/cn=jdoe",
            ),
            _make_mapi_entry(PR_RECIPIENT_TYPE, data_as_integer=1),
            _make_mapi_entry(PR_ADDRTYPE, data_as_string="EX"),
            _make_mapi_entry(PR_SMTP_ADDRESS, data_as_string="jane@example.com"),
        ]
        recip = _make_record_set(entries)

        msg = _make_message(transport_headers=None, recipients=[recip])
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        assert "jane@example.com" in parsed["To"]

    def test_reconstruct_with_html_body(self):
        """Test EML reconstruction with HTML body."""
        msg = _make_message(
            subject="HTML Message",
            transport_headers="From: sender@example.com\r\nSubject: HTML Message\r\n",
            plain_text_body="Plain text",
            html_body="<html><body><b>Bold text</b></body></html>",
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        text_parts = [p for p in parsed.walk() if p.get_content_type() == "text/plain"]
        html_parts = [p for p in parsed.walk() if p.get_content_type() == "text/html"]
        assert len(text_parts) >= 1
        assert "Plain text" in text_parts[0].get_payload(decode=True).decode()
        assert len(html_parts) >= 1
        assert "Bold text" in html_parts[0].get_payload(decode=True).decode()

    def test_reconstruct_with_attachments(self):
        """Test EML reconstruction with attachments."""
        att = _make_attachment(
            data=b"Hello",
            long_filename="test.txt",
            mime_type="text/plain",
        )

        msg = _make_message(
            subject="With Attachment",
            transport_headers=(
                "From: sender@example.com\r\nSubject: With Attachment\r\n"
            ),
            plain_text_body="See attached",
            num_attachments=1,
            attachments=[att],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        # Check attachment is present
        att_parts = [
            p for p in parsed.walk() if p.get_content_disposition() == "attachment"
        ]
        assert len(att_parts) == 1
        assert att_parts[0].get_filename() == "test.txt"
        assert att_parts[0].get_content_type() == "text/plain"

        # Check body
        text_parts = [p for p in parsed.walk() if p.get_content_type() == "text/plain"]
        assert any(
            "See attached" in p.get_payload(decode=True).decode() for p in text_parts
        )

    def test_reconstruct_oversized_attachment_fails_message(self, settings):
        """An attachment beyond the per-message budget fails the WHOLE message
        (it lands in failure_count via _reconstruct_plan_item) — never a
        silently truncated 'success'."""
        settings.MAX_INCOMING_EMAIL_SIZE = 64
        att = _make_attachment(data=b"x" * 100, long_filename="big.bin")
        msg = _make_message(
            subject="Too big",
            transport_headers="From: sender@example.com\r\nSubject: Too big\r\n",
            plain_text_body="body",
            num_attachments=1,
            attachments=[att],
        )
        with pytest.raises(OversizedAttachmentError):
            reconstruct_eml(msg)

    def test_reconstruct_with_inline_image(self):
        """Test EML reconstruction with inline image (CID)."""
        att = _make_attachment(
            data=b"\x89PNG\r\n\x1a\n",
            long_filename="image.png",
            mime_type="image/png",
            content_id="img001@example.com",
            attach_method=1,  # ATTACH_BY_VALUE
        )

        msg = _make_message(
            subject="Inline Image",
            transport_headers=("From: sender@example.com\r\nSubject: Inline Image\r\n"),
            html_body='<html><body><img src="cid:img001@example.com"></body></html>',
            num_attachments=1,
            attachments=[att],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        # Check inline attachment
        inline_parts = [
            p for p in parsed.walk() if p.get_content_disposition() == "inline"
        ]
        assert len(inline_parts) == 1
        assert inline_parts[0].get_content_type() == "image/png"
        assert "img001@example.com" in (inline_parts[0]["Content-ID"] or "")

    @pytest.mark.parametrize(
        "properties", [{"content_id": "a b@c"}, {"mime_type": "image/png\r\nX: y"}]
    )
    def test_reconstruct_attachment_with_an_unusable_property(self, properties):
        """The composer refuses the value: the message is still imported."""
        att = _make_attachment(data=b"x", long_filename="a.png", **properties)
        msg = _make_message(
            transport_headers="From: a@b.com\r\n", num_attachments=1, attachments=[att]
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        (part,) = [p for p in parsed.walk() if p.get_filename() == "a.png"]
        assert part.get_content_type() == "application/octet-stream"
        assert part.get_content_disposition() == "attachment"
        assert part["Content-ID"] is None

    def test_reconstruct_attachment_mime_type(self):
        """Test that attachment MIME type is read from MAPI properties."""
        att = _make_attachment(
            data=b"%PDF-1.4",
            long_filename="document.pdf",
            mime_type="application/pdf",
        )
        msg = _make_message(
            transport_headers="From: a@b.com\r\n",
            num_attachments=1,
            attachments=[att],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        att_parts = [
            p for p in parsed.walk() if p.get_content_disposition() == "attachment"
        ]
        assert len(att_parts) == 1
        assert att_parts[0].get_content_type() == "application/pdf"

    def test_reconstruct_attachment_no_mime_type_defaults(self):
        """Test that missing MIME type defaults to application/octet-stream."""
        att = _make_attachment(
            data=b"\x00\x01\x02",
            long_filename="binary.dat",
            mime_type=None,
        )
        msg = _make_message(
            transport_headers="From: a@b.com\r\n",
            num_attachments=1,
            attachments=[att],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        att_parts = [
            p for p in parsed.walk() if p.get_content_disposition() == "attachment"
        ]
        assert len(att_parts) == 1
        assert att_parts[0].get_content_type() == "application/octet-stream"

    def test_reconstruct_delivery_status_attachment_does_not_crash(self):
        """A DSN delivery-status part imports without crashing the composer.

        Regression: bounce/read-receipt reports in a PST carry the
        delivery-status body as a flat-bytes MAPI attachment. Fed to the strict
        composer as message/delivery-status, email.generator walked the base64
        string character by character and raised "'str' object has no attribute
        'policy'", dropping the whole message. The composer now relabels the
        part to text/plain (content preserved, readable), so reconstructing the
        report no longer crashes.
        """
        dsn = (
            b"Reporting-MTA: dns; mx.example.com\r\n"
            b"Final-Recipient: rfc822; nobody@example.com\r\n"
            b"Action: failed\r\nStatus: 5.1.1\r\n"
        )
        att = _make_attachment(
            data=dsn,
            long_filename="details.txt",
            mime_type="message/delivery-status",
        )
        msg = _make_message(
            transport_headers="From: daemon@example.com\r\n",
            plain_text_body="Delivery failed",
            num_attachments=1,
            attachments=[att],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes, policy=email.policy.default)

        part = next(p for p in parsed.walk() if p.get_filename() == "details.txt")
        # Relabelled to a safe leaf type; content preserved verbatim.
        assert part.get_content_type() == "text/plain"
        assert part.get_payload(decode=True) == dsn
        # The original message/delivery-status type is never emitted.
        assert b"message/delivery-status" not in eml_bytes

    def test_reconstruct_skips_empty_attachment(self):
        """Blank/whitespace-only attachments (e.g. empty DSN parts) are dropped.

        libpff surfaces empty diagnostic report parts as attachments; importing
        them produces 0-byte attachments that render as broken in the UI while
        carrying no information.
        """
        empty = _make_attachment(
            data=b"\r\n",
            long_filename="empty.txt",
            mime_type="text/rfc822-headers",
        )
        msg = _make_message(
            transport_headers="From: a@b.com\r\n",
            plain_text_body="body",
            num_attachments=1,
            attachments=[empty],
        )
        eml_bytes = reconstruct_eml(msg)
        parsed = email.message_from_bytes(eml_bytes)

        att_parts = [
            p for p in parsed.walk() if p.get_content_disposition() == "attachment"
        ]
        assert att_parts == []

    def test_reconstruct_rfc822_headers_attachment_is_displayable(self):
        """text/rfc822-headers is relabelled so it doesn't show as 0 bytes.

        Regression: the original-headers part of a DSN composes fine, but
        on re-parse the display parser previously dropped the body of
        text/rfc822-headers, so the UI showed a 0-byte attachment. The
        importer normalizes the label to text/plain, which round-trips
        with its content intact.
        """

        headers = (
            b"Return-Path: <sender@example.com>\r\n"
            b"From: Sender <sender@example.com>\r\n"
            b"To: Recipient <rcpt@example.com>\r\n"
            b"Subject: original\r\n"
        )
        att = _make_attachment(
            data=headers,
            long_filename="Message Headers.txt",
            mime_type="text/rfc822-headers",
        )
        msg = _make_message(
            transport_headers="From: daemon@example.com\r\n",
            plain_text_body="Delivered",
            num_attachments=1,
            attachments=[att],
        )
        eml_bytes = reconstruct_eml(msg)

        # Re-parse the stored .eml the way the message view does.
        parsed = parse_email(eml_bytes)
        headers_att = next(
            a for a in parsed["attachments"] if a["name"] == "Message Headers.txt"
        )
        assert headers_att["type"] == "text/plain"
        assert headers_att["size"] == len(headers)

    def test_reconstruct_empty_message(self):
        """Test EML reconstruction with no body."""
        msg = _make_message(
            subject="Empty",
            transport_headers="From: sender@example.com\r\nSubject: Empty\r\n",
            plain_text_body=None,
            html_body=None,
        )
        eml_bytes = reconstruct_eml(msg)
        # Should not raise and should produce valid bytes
        assert isinstance(eml_bytes, bytes)
        assert len(eml_bytes) > 0

    @pytest.mark.parametrize("sender_name", [None, "Bob", "bob@example.org"])
    def test_reconstruct_no_sender_uses_the_unknown_sender(self, sender_name):
        """Without a sender address, the message still composes, from an
        address in the reserved ``.invalid`` domain: not one of the mailbox's
        domain, which would make up a colleague. ``sender_name`` is a name
        even when it looks like an address.

        Regression: previously an empty 'from' was set, which made
        compose_email raise and the importer silently dropped messages.
        """
        msg = _make_message(
            subject="Orphan",
            sender_name=sender_name,
            transport_headers=None,
            plain_text_body="No sender here",
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="target@example.org")
        parsed = email.message_from_bytes(eml_bytes)

        assert parsed["From"] == "Unknown Sender <unknown@sender.invalid>"

    @pytest.mark.parametrize(
        "from_lines",
        [
            "From: a@example.org, b@example.net\r\n",
            "From: a@example.org; b@example.net\r\n",
            "From: a@example.org\r\nFrom: b@example.net\r\n",
            # One mailbox among entries that are none: the list left looks
            # like one author, but the field named more.
            "From: a@example.org, <b@example.net\r\n",
            "From: Team: a@example.org;\r\n",
            "From: a@example.org, (x\r\n",
        ],
    )
    def test_reconstruct_transport_headers_without_a_single_from(self, from_lines):
        """Several authors leave no sender: none of them is picked, by the
        header or by MAPI."""
        msg = _make_message(
            transport_headers=f"{from_lines}To: user@example.org\r\n",
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_SENDER_SMTP_ADDRESS, data_as_string="a@example.org"
                ),
            ],
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed.get_all("From") == ["Unknown Sender <unknown@sender.invalid>"]

    def test_reconstruct_transport_from_display_name_is_no_address(self):
        """``victim@bank.example <attacker@evil.example>`` is from the
        attacker, whatever MAPI says."""
        msg = _make_message(
            transport_headers=(
                "From: victim@bank.example <attacker@evil.example>\r\n"
                "To: user@example.org\r\n"
            ),
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_SENDER_SMTP_ADDRESS, data_as_string="victim@bank.example"
                ),
            ],
        )
        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["From"] == "attacker@evil.example"

    def test_reconstruct_shared_mailbox_delegate_ignores_creator_smtp(
        self, shared_mailbox_delegate_send_message
    ):
        """A Sent Item of the shared mailbox "Contact", sent by a delegate,
        where every SENDER/SENT_REPRESENTING address is an X.500 DN. The
        creator and last modifier are not the sender: the From is unknown."""
        parsed = email.message_from_bytes(
            reconstruct_eml(shared_mailbox_delegate_send_message)
        )

        assert parsed["From"] == f"Unknown Sender <{UNKNOWN_SENDER}>"
        assert parsed["Sender"] is None
        # No recipient row, and PR_DISPLAY_TO holds display names: no To.
        assert parsed["To"] is None

    def test_reconstruct_shared_mailbox_delegate_with_x500_map(
        self, shared_mailbox_delegate_send_message
    ):
        """The PST pairs the shared mailbox's DN with its SMTP address
        elsewhere: the From is the shared mailbox."""
        x500 = X500Map()
        x500.add(SHARED_MAILBOX_DN.lower(), "contact@acme.org")

        parsed = email.message_from_bytes(
            reconstruct_eml(shared_mailbox_delegate_send_message, x500=x500)
        )

        assert parsed["From"] == "Contact <contact@acme.org>"
        assert parsed["Sender"] is None

    def test_reconstruct_transport_x500_from_resolves_via_sent_representing(self):
        """Exchange shared-mailbox case: transport_headers has the X.500 DN
        but PR_SENT_REPRESENTING_SMTP_ADDRESS holds the real SMTP.

        Regression: previously the X.500 DN flowed straight into the EML
        From header, producing an invalid correspondent downstream.
        """
        transport = (
            "From: Contact </O=EXCHANGELABS/OU=GRP/CN=RECIPIENTS/CN=ABC123>\r\n"
            "To: user@example.org\r\n"
            "Subject: Internal\r\n"
        )
        sender_entries = [
            _make_mapi_entry(
                PR_SENT_REPRESENTING_SMTP_ADDRESS,
                data_as_string="Contact@example.com",
            ),
            _make_mapi_entry(
                PR_SENT_REPRESENTING_NAME, data_as_string="Contact (MAPI)"
            ),
        ]
        msg = _make_message(
            transport_headers=transport,
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="user@example.org")
        parsed = email.message_from_bytes(eml_bytes)

        # The header gives no mailbox, so the sender is all MAPI's.
        assert parsed["From"] == '"Contact (MAPI)" <Contact@example.com>'

    def test_reconstruct_sent_on_behalf_has_sender_header(self):
        msg = _make_message(
            sender_name="John",
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_SENDER_SMTP_ADDRESS, data_as_string="john@acme.org"
                ),
                _make_mapi_entry(
                    PR_SENT_REPRESENTING_SMTP_ADDRESS, data_as_string="c@acme.org"
                ),
                _make_mapi_entry(PR_SENT_REPRESENTING_NAME, data_as_string="Contact"),
            ],
        )

        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["From"] == "Contact <c@acme.org>"
        assert parsed["Sender"] == "John <john@acme.org>"

    def test_reconstruct_encoded_header_values(self):
        """Encoded words of the transport headers are read once, as written."""
        msg = _make_message(
            transport_headers=(
                "From: c@acme.org\r\n"
                "Subject: =?utf-8?q?Caf=C3=A9_cr=C3=A8me?=\r\n =?iso-8859-1?q?_=E9t=E9?=\r\n"
                "In-Reply-To: <b@x.example>\r\n"
                "References: <a@x.example>\r\n <b@x.example>\r\n"
            )
        )

        parsed = parse_email(reconstruct_eml(msg))

        assert parsed["subject"] == "Café crème été"
        assert parsed["inReplyTo"] == ["b@x.example"]
        assert parsed["references"] == ["a@x.example", "b@x.example"]

    @pytest.mark.parametrize(
        ("sender", "expected"),
        [
            ("Sender: John <john@acme.org>\r\n", "John <john@acme.org>"),
            ("Sender: C@acme.org\r\n", None),
            ("Sender: a@acme.org, b@acme.org\r\n", None),
            ("Sender: a@acme.org\r\nSender: b@acme.org\r\n", None),
            # The fax address has no SMTP one: the field still names two.
            ("Sender: a@acme.org, IMCEAFAX-123@acme.org\r\n", None),
            ("Sender: a@acme.org, /O=ORG/CN=X\r\n", None),
            ("Sender: a@acme.org, <junk\r\n", None),
        ],
    )
    def test_reconstruct_header_sender(self, sender, expected):
        """A single Sender of another mailbox than From is kept."""
        msg = _make_message(transport_headers=f"From: c@acme.org\r\n{sender}")

        parsed = email.message_from_bytes(reconstruct_eml(msg))

        assert parsed["Sender"] == expected

    @pytest.mark.parametrize(
        ("compressed", "rtf"),
        [
            (_lzfu([b"{\\rtf1\\ansi hey man}"]), b"{\\rtf1\\ansi hey man}"),
            # "{\rtf1" and "\par " come from the dictionary.
            (_lzfu([(0, 6), b" a", (170, 5), b"b}"]), b"{\\rtf1 a\\par b}"),
            # A reference may copy what it writes: "a" is at 207 + 7.
            (_lzfu([b"{\\rtf1 a", (214, 4), b"}"]), b"{\\rtf1 aaaaa}"),
            (_lzfu([b"{\\rtf1 x}\x00\x00"]), b"{\\rtf1 x}"),
            (_mela(b"{\\rtf1 plain}"), b"{\\rtf1 plain}"),
            (_mela(b"{\\rtf1 plain}", raw_size=13), b"{\\rtf1 plain}"),
        ],
        ids=[
            "literals",
            "dictionary",
            "self-copy",
            "trailing-nul",
            "uncompressed",
            "uncompressed-exact-size",
        ],
    )
    def test_reconstruct_rtf_only_body_becomes_an_attachment(self, compressed, rtf):
        msg = _make_message(
            plain_text_body=None,
            html_body=None,
            sender_mapi_entries=[_make_mapi_entry(PR_RTF_COMPRESSED, data=compressed)],
        )
        # libpff allocates the size the header claims: never read.
        type(msg).rtf_body = property(Mock(side_effect=AssertionError))

        parsed = email.message_from_bytes(reconstruct_eml(msg))

        parts = [p for p in parsed.walk() if p.get_filename() == RTF_BODY_FILENAME]
        assert len(parts) == 1
        assert parts[0].get_content_type() == "application/rtf"
        assert parts[0].get_payload(decode=True) == rtf

    @pytest.mark.parametrize(
        ("text", "html", "compressed"),
        [
            ("Body", None, _lzfu([b"{\\rtf1 Body}"])),
            (None, b"<p>Body</p>", _lzfu([b"{\\rtf1 Body}"])),
            (None, None, _lzfu([b"\x00"])),
            (None, None, b""),
            (None, None, None),
        ],
        ids=["text", "html", "nul-only", "empty", "absent"],
    )
    def test_reconstruct_no_rtf_attachment(self, text, html, compressed):
        entries = []
        if compressed is not None:
            entries.append(_make_mapi_entry(PR_RTF_COMPRESSED, data=compressed))
        msg = _make_message(
            plain_text_body=text, html_body=html, sender_mapi_entries=entries
        )

        eml = reconstruct_eml(msg)

        assert RTF_BODY_FILENAME.encode() not in eml

    @pytest.mark.parametrize(
        "compressed",
        [
            b"LZFu",
            _lzfu([b"{\\rtf1}"], crc=0),
            _lzfu([b"{\\rtf1}"], raw_size=6),
            _lzfu([b"{\\rtf1}"], raw_size=8),
            _lzfu([b"{\\rtf1}"], end=False),
            _lzfu([b"{\\rtf1}"], cut=1),
            _lzfu([b"{\\rtf1}"])[:-1],
            _lzfu([b"{\\rtf1}"]) + b"\x00",
            _lzfu([b"{\\rtf1}"], raw_size=0xFFFFFFFF) + b"\x00",
            _lzfu([b"{\\rtf1}"])[:8] + b"ABCD" + _lzfu([b"{\\rtf1}"])[12:],
            # Runs past RAWSIZE, then never ends.
            _lzfu([b"{\\rtf1}"] + [(0, 17)] * 10_000, raw_size=7, end=False),
            _mela(b"{\\rtf1}", raw_size=6),
            _mela(b"{\\rtf1}", raw_size=8),
        ],
        ids=[
            "truncated-header",
            "crc",
            "longer-than-rawsize",
            "shorter-than-rawsize",
            "no-end-marker",
            "truncated-reference",
            "compsize-short",
            "compsize-long",
            "compsize-long-oversized",
            "unknown-type",
            "runs-past-rawsize",
            "uncompressed-shorter-than-rawsize",
            "uncompressed-longer-than-rawsize",
        ],
    )
    def test_reconstruct_corrupt_rtf_body_is_logged(self, compressed, caplog):
        msg = _make_message(
            plain_text_body=None,
            html_body=None,
            sender_mapi_entries=[_make_mapi_entry(PR_RTF_COMPRESSED, data=compressed)],
        )

        with caplog.at_level(logging.WARNING):
            eml = reconstruct_eml(msg)

        assert RTF_BODY_FILENAME.encode() not in eml
        assert "Failed to read the RTF body of a PST message" in caplog.text

    def test_reconstruct_unreadable_rtf_body_is_logged(self, caplog):
        """libpff failing to read the value is not a message without RTF."""
        entry = _make_mapi_entry(PR_RTF_COMPRESSED)
        type(entry).data = property(Mock(side_effect=OSError("bad block")))
        msg = _make_message(
            plain_text_body=None, html_body=None, sender_mapi_entries=[entry]
        )

        with caplog.at_level(logging.WARNING):
            eml = reconstruct_eml(msg)

        assert RTF_BODY_FILENAME.encode() not in eml
        assert "Failed to read MAPI property 0x1009: bad block" in caplog.text

    @pytest.mark.parametrize("raw_size", [11, 0xFFFFFFFF])
    def test_reconstruct_oversized_rtf_body(self, settings, raw_size):
        """The size the header claims is checked before anything is read."""
        settings.MAX_INCOMING_EMAIL_SIZE = 10
        msg = _make_message(
            plain_text_body=None,
            html_body=None,
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_RTF_COMPRESSED, data=_lzfu([b"{}"], raw_size=raw_size)
                )
            ],
        )

        with pytest.raises(OversizedAttachmentError):
            reconstruct_eml(msg)

    def test_rtf_bodies_read_as_libpff_reads_them(self):
        """The LZFu bodies of a PST Outlook wrote, decompressed as libpff
        does, which adds a zero: its end marker writes two, pypff drops
        one."""

        def messages(folder):
            for i in range(folder.number_of_sub_messages):
                yield folder.get_sub_message(i)
            for i in range(folder.number_of_sub_folders):
                yield from messages(folder.get_sub_folder(i))

        pst = pypff.file()
        pst.open(str(Path(__file__).parents[1] / "resources" / "Outlook.pst"))
        try:
            bodies = []
            for message in messages(pst.get_root_folder()):
                compressed = get_mapi_property_data(message, PR_RTF_COMPRESSED)
                if compressed and compressed[8:12] == b"LZFu":
                    bodies.append((compressed, message.rtf_body))
        finally:
            pst.close()

        assert len(bodies) == 2
        for compressed, rtf in bodies:
            assert _decompress_rtf(compressed, 10**9) + b"\x00" == rtf

    def test_reconstruct_attachment_names_in_the_message_codepage(self):
        name = _make_mapi_entry(
            PR_ATTACH_LONG_FILENAME, data="отчёт.txt".encode("cp1251")
        )
        name.value_type = PT_STRING8
        attachment = _make_attachment(long_filename=None)
        rs = _make_record_set([name])
        attachment.number_of_record_sets = 1
        attachment.get_record_set = lambda idx: rs
        msg = _make_message(
            num_attachments=1,
            attachments=[attachment],
            sender_mapi_entries=[
                _make_mapi_entry(PR_MESSAGE_CODEPAGE, data_as_integer=1251)
            ],
        )

        parsed = email.message_from_bytes(
            reconstruct_eml(msg), policy=email.policy.default
        )

        names = [p.get_filename() for p in parsed.walk() if p.get_filename()]
        assert names == ["отчёт.txt"]

    @pytest.mark.parametrize(
        "failure",
        ["list", "attachment"],
    )
    def test_reconstruct_unreadable_attachments_are_logged(self, caplog, failure):
        if failure == "list":
            msg = _make_message()
            type(msg).number_of_attachments = property(
                Mock(side_effect=OSError("corrupt"))
            )
            expected = "Failed to read the attachment list of a PST message"
        else:
            msg = _make_message(num_attachments=1)
            expected = "Failed to read attachment 0 of a PST message"

        with caplog.at_level(logging.WARNING):
            reconstruct_eml(msg)

        assert expected in caplog.text


# --- HTML encoding tests ---


class TestHtmlDecoding:
    """Tests for HTML body encoding detection."""

    def test_decode_utf8_html(self):
        """Test decoding UTF-8 HTML bytes."""
        html = "<html><body>Héllo wörld</body></html>".encode("utf-8")
        result = _decode_html_bytes(html)
        assert "Héllo wörld" in result

    def test_decode_cp1252_html(self):
        """Test decoding Windows-1252 HTML bytes (common for Outlook)."""
        # \x93 and \x94 are left/right double quotes in cp1252
        html = b"<html><body>\x93Hello\x94</body></html>"
        result = _decode_html_bytes(html)
        assert "Hello" in result
        # Should not have replacement characters
        assert "\ufffd" not in result

    def test_decode_html_with_meta_charset(self):
        """Test encoding detection from HTML meta charset tag."""
        html = (
            b'<html><head><meta charset="iso-8859-1"></head>'
            b"<body>\xe9l\xe8ve</body></html>"
        )
        result = _decode_html_bytes(html)
        assert "élève" in result

    @pytest.mark.parametrize(
        "charset",
        ["punycode", "idna", "undefined", "unicode_escape", "raw_unicode_escape"]
        + ["a\0b", "no-such-charset"],
    )
    def test_decode_html_with_a_name_that_is_no_charset(self, charset):
        """The body is read as if it had no charset."""
        html = f'<meta charset="{charset}"><p>\\u00e9 .xn--9ca. b-a'

        assert _decode_html_bytes(html.encode("utf-8")) == html

    def test_decode_html_string_passthrough(self):
        """Test that string HTML body passes through without decoding."""
        msg = _make_message(
            transport_headers="From: a@b.com\r\n",
            plain_text_body=None,
            html_body="<html>Already a string</html>",
        )
        eml_bytes = reconstruct_eml(msg)
        assert b"Already a string" in eml_bytes


# --- Sender extraction tests ---


class TestSenderExtraction:
    """Tests for MAPI sender property extraction."""

    def test_smtp_sender(self):
        """Test extracting SMTP sender from MAPI properties."""
        entries = [
            _make_mapi_entry(PR_SENDER_EMAIL_ADDRESS, data_as_string="user@test.com"),
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="SMTP"),
        ]
        rs = _make_record_set(entries)
        msg = Mock()
        msg.number_of_record_sets = 1
        msg.get_record_set = lambda idx: rs
        _set_sender_name(msg, "Test User")

        result = _extract_sender_from_mapi(msg)
        assert result == ({"name": "Test User", "email": "user@test.com"}, None)

    def test_ex_sender_with_smtp_fallback(self):
        """Test extracting Exchange sender with SMTP fallback."""
        entries = [
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="EX"),
            _make_mapi_entry(
                PR_SENDER_EMAIL_ADDRESS,
                data_as_string="/O=ORG/OU=Group/cn=jdoe",
            ),
            _make_mapi_entry(PR_SENDER_SMTP_ADDRESS, data_as_string="jdoe@company.com"),
        ]
        rs = _make_record_set(entries)
        msg = Mock()
        msg.number_of_record_sets = 1
        msg.get_record_set = lambda idx: rs
        _set_sender_name(msg, "John Doe")

        result = _extract_sender_from_mapi(msg)
        assert result == ({"name": "John Doe", "email": "jdoe@company.com"}, None)

    @pytest.mark.parametrize(
        "sender_name",
        [
            "John Doe",
            "fallback@test.com",
            "Jean DUPONT (jean.dupont@example.org)",
            "Bob <bob@example.org>",
        ],
    )
    def test_sender_name_is_never_an_address(self, sender_name):
        """Without an address property there is no sender, whatever the
        display name holds."""
        msg = Mock()
        msg.number_of_record_sets = 0
        _set_sender_name(msg, sender_name)

        assert _extract_sender_from_mapi(msg) == (None, None)

    def test_sender_address_property_in_outlook_display_form(self):
        """Outlook's ``Name (addr)`` form in the address property itself is
        repaired, and its name is used when the message has none."""
        msg = _make_item_with_properties(
            [
                (
                    PR_SENDER_SMTP_ADDRESS,
                    {"data_as_string": "Jean DUPONT (jean.dupont@example.org)"},
                ),
            ]
        )
        _set_sender_name(msg, "")

        result = _extract_sender_from_mapi(msg)
        assert result == (
            {"name": "Jean DUPONT", "email": "jean.dupont@example.org"},
            None,
        )

    def test_sender_name_repeating_the_address_is_dropped(self):
        msg = _make_item_with_properties(
            [(PR_SENDER_SMTP_ADDRESS, {"data_as_string": "jean@example.org"})]
        )
        _set_sender_name(msg, "Jean@Example.org")

        result = _extract_sender_from_mapi(msg)
        assert result == ({"name": "", "email": "jean@example.org"}, None)

    def test_long_sender_name_is_cut(self):
        msg = _make_item_with_properties(
            [(PR_SENDER_SMTP_ADDRESS, {"data_as_string": "jean@example.org"})]
        )
        _set_sender_name(msg, "é" * 300)

        result = _extract_sender_from_mapi(msg)
        assert result == ({"name": "é" * 255, "email": "jean@example.org"}, None)

    def test_sender_name_is_read_in_the_message_codepage(self):
        """As PR_SENT_REPRESENTING_NAME is: libpff gives CP1251 as CP1252."""
        cp1251 = "Жан".encode("cp1251")
        name = _make_mapi_entry(
            PR_SENDER_NAME, data=cp1251, data_as_string=cp1251.decode("cp1252")
        )
        name.value_type = PT_STRING8
        rs = _make_record_set(
            [name, _make_mapi_entry(PR_SENDER_SMTP_ADDRESS, data_as_string="j@x.org")]
        )
        msg = Mock()
        msg.sender_name = cp1251.decode("cp1252")
        msg.number_of_record_sets = 1
        msg.get_record_set = lambda idx: rs

        assert _extract_sender_from_mapi(msg, codepage=1251) == (
            {"name": "Жан", "email": "j@x.org"},
            None,
        )

    def test_sent_representing_smtp_used_when_sender_is_x500(self):
        """Shared-mailbox sender: PR_SENDER_* is X.500, SMTP only on
        PR_SENT_REPRESENTING_*. The representing SMTP must win."""
        entries = [
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="EX"),
            _make_mapi_entry(
                PR_SENDER_EMAIL_ADDRESS,
                data_as_string="/O=EXCHANGELABS/OU=GRP/CN=RECIPIENTS/CN=ABC123",
            ),
            _make_mapi_entry(
                PR_SENT_REPRESENTING_SMTP_ADDRESS,
                data_as_string="Contact@example.com",
            ),
            _make_mapi_entry(PR_SENT_REPRESENTING_NAME, data_as_string="Contact"),
        ]
        rs = _make_record_set(entries)
        msg = Mock()
        msg.number_of_record_sets = 1
        msg.get_record_set = lambda idx: rs
        _set_sender_name(msg, "Some User")

        result = _extract_sender_from_mapi(msg)
        assert result == ({"name": "Contact", "email": "Contact@example.com"}, None)

    def test_sent_representing_email_used_when_smtp_missing(self):
        """Fallback to PR_SENT_REPRESENTING_EMAIL_ADDRESS if it looks SMTP."""
        entries = [
            _make_mapi_entry(PR_SENDER_EMAIL_ADDRESS, data_as_string="/O=ORG/CN=user"),
            _make_mapi_entry(
                PR_SENT_REPRESENTING_EMAIL_ADDRESS,
                data_as_string="rep@example.com",
            ),
        ]
        rs = _make_record_set(entries)
        msg = Mock()
        msg.number_of_record_sets = 1
        msg.get_record_set = lambda idx: rs
        _set_sender_name(msg, "")

        result = _extract_sender_from_mapi(msg)
        assert result == ({"name": "", "email": "rep@example.com"}, None)

    def test_sent_on_behalf_gives_from_and_sender(self):
        """A delegate sending for a shared mailbox: From is the mailbox sent
        for, Sender the delegate (MS-OXCMAIL 2.1.3.1.3, 2.1.3.1.4)."""
        msg = _make_item_with_properties(
            [
                (PR_SENDER_SMTP_ADDRESS, {"data_as_string": "john@acme.org"}),
                (PR_SENT_REPRESENTING_SMTP_ADDRESS, {"data_as_string": "c@acme.org"}),
                (PR_SENT_REPRESENTING_NAME, {"data_as_string": "Contact"}),
            ]
        )
        _set_sender_name(msg, "John")

        assert _extract_sender_from_mapi(msg) == (
            {"name": "Contact", "email": "c@acme.org"},
            {"name": "John", "email": "john@acme.org"},
        )

    def test_same_mailbox_gives_no_sender(self):
        """Sending on one's own behalf: no Sender, and the From takes the
        sender's name when sent-representing has none."""
        msg = _make_item_with_properties(
            [
                (PR_SENDER_SMTP_ADDRESS, {"data_as_string": "John@acme.org"}),
                (
                    PR_SENT_REPRESENTING_SMTP_ADDRESS,
                    {"data_as_string": "john@acme.org"},
                ),
            ]
        )
        _set_sender_name(msg, "John")

        assert _extract_sender_from_mapi(msg) == (
            {"name": "John", "email": "john@acme.org"},
            None,
        )

    def test_creator_and_last_modifier_are_not_senders(self):
        """The last modifier can be the mailbox owner, not the sender."""
        msg = _make_item_with_properties(
            [
                (PR_CREATOR_SMTP_ADDRESS, {"data_as_string": "a@acme.org"}),
                (PR_LAST_MODIFIER_SMTP_ADDRESS, {"data_as_string": "b@acme.org"}),
            ]
        )
        _set_sender_name(msg, "A")

        assert _extract_sender_from_mapi(msg) == (None, None)

    def test_x500_sender_resolved_by_the_map(self):
        msg = _make_item_with_properties(
            [(PR_SENDER_EMAIL_ADDRESS, {"data_as_string": "/O=ORG/CN=JDOE"})]
        )
        _set_sender_name(msg, "John")
        x500 = X500Map()
        x500.add("/o=org/cn=jdoe", "jdoe@acme.org")

        assert _extract_sender_from_mapi(msg, x500) == (
            {"name": "John", "email": "jdoe@acme.org"},
            None,
        )

    @pytest.mark.parametrize("tag", [PR_SENT_REPRESENTING_ENTRYID, PR_SENDER_ENTRYID])
    def test_one_off_entry_id_when_no_address_property(self, tag):
        msg = _make_item_with_properties(
            [(tag, {"data": _one_off("Jean", "SMTP", "jean@acme.org")})]
        )
        _set_sender_name(msg, "")

        assert _extract_sender_from_mapi(msg) == (
            {"name": "Jean", "email": "jean@acme.org"},
            None,
        )


# --- Recipient extraction tests ---


class TestRecipientExtraction:
    """Tests for MAPI recipient table extraction."""

    def test_extract_to_cc_bcc(self):
        """Test extracting To, Cc, Bcc from recipient table."""
        recipients = [
            _make_recipient("To User", "to@test.com", recip_type=1),
            _make_recipient("Cc User", "cc@test.com", recip_type=2),
            _make_recipient("Bcc User", "bcc@test.com", recip_type=3),
        ]
        msg = _message_with_recipients(recipients)

        result = _extract_recipients_from_mapi(msg)
        assert len(result["to"]) == 1
        assert result["to"][0]["email"] == "to@test.com"
        assert len(result["cc"]) == 1
        assert result["cc"][0]["email"] == "cc@test.com"
        assert len(result["bcc"]) == 1
        assert result["bcc"][0]["email"] == "bcc@test.com"

    @pytest.mark.parametrize(
        ("recip_type", "key"),
        [
            (0x10000001, "to"),
            (0x80000002, "cc"),
            (0x10000003, "bcc"),
        ],
    )
    def test_recipient_type_flags(self, recip_type, key):
        """The resend flags of PR_RECIPIENT_TYPE do not change the field."""
        row = _make_recipient("User", "user@test.com", recip_type=recip_type)
        result = _extract_recipients_from_mapi(_message_with_recipients([row]))
        assert result[key] == [{"name": "User", "email": "user@test.com"}]

    def test_row_without_type_is_a_to(self):
        """A row without PR_RECIPIENT_TYPE is a To."""
        row = _make_record_set(
            [_make_mapi_entry(PR_EMAIL_ADDRESS, data_as_string="user@test.com")]
        )
        result = _extract_recipients_from_mapi(_message_with_recipients([row]))
        assert result["to"] == [{"name": "", "email": "user@test.com"}]

    @pytest.mark.parametrize("recip_type", [0, 4, 0x10000000])
    def test_originator_and_unknown_types_are_skipped(self, recip_type):
        """0 is the originator (MAPI_ORIG); other values are no field."""
        row = _make_recipient("User", "user@test.com", recip_type=recip_type)
        result = _extract_recipients_from_mapi(_message_with_recipients([row]))
        assert result == {"to": [], "cc": [], "bcc": []}

    def test_no_recipient_table(self):
        """libpff gives None for a message without a recipient table."""
        msg = Mock(spec=pypff.message)
        msg.recipients = None
        assert _extract_recipients_from_mapi(msg) == {"to": [], "cc": [], "bcc": []}

    def test_unreadable_recipient_table(self):
        """A table libpff cannot read gives no recipients."""
        msg = Mock(spec=pypff.message)
        type(msg).recipients = property(Mock(side_effect=OSError("corrupt")))
        assert _extract_recipients_from_mapi(msg) == {"to": [], "cc": [], "bcc": []}

    def test_unreadable_recipient_row_is_skipped(self):
        """A row libpff cannot read is skipped; the others are kept."""
        rows = [_make_recipient("Bob", "bob@test.com")]
        table = Mock(spec=pypff.recipients)
        table.number_of_recipients = 2
        table.get_recipient = Mock(side_effect=[OSError("corrupt"), rows[0]])
        msg = Mock(spec=pypff.message)
        msg.recipients = table
        result = _extract_recipients_from_mapi(msg)
        assert result["to"] == [{"name": "Bob", "email": "bob@test.com"}]

    def test_ex_recipient_resolved(self):
        """Test Exchange EX recipient resolved via PR_SMTP_ADDRESS."""
        entries = [
            _make_mapi_entry(PR_DISPLAY_NAME, data_as_string="Jane"),
            _make_mapi_entry(
                PR_EMAIL_ADDRESS,
                data_as_string="/O=ORG/cn=Recipients/cn=jane",
            ),
            _make_mapi_entry(PR_RECIPIENT_TYPE, data_as_integer=1),
            _make_mapi_entry(PR_ADDRTYPE, data_as_string="EX"),
            _make_mapi_entry(PR_SMTP_ADDRESS, data_as_string="jane@corp.com"),
        ]
        msg = _message_with_recipients([_make_record_set(entries)])

        result = _extract_recipients_from_mapi(msg)
        assert len(result["to"]) == 1
        assert result["to"][0]["email"] == "jane@corp.com"

    @pytest.mark.parametrize(
        "display_name",
        [
            "Jean DUPONT (jean.dupont@example.org)",
            "'Marie (marie@example.org)'",
            "marie@example.org",
            "'jean.dupont@example.org'",
        ],
    )
    def test_recipient_without_address_property_is_skipped(self, display_name):
        """The display name is not an address, even one that looks like it."""
        msg = _message_with_recipients([_make_recipient(display_name, None)])

        assert _extract_recipients_from_mapi(msg) == {"to": [], "cc": [], "bcc": []}

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            ("jean@example.org", ("", "jean@example.org")),
            ("'jean@example.org'", ("", "jean@example.org")),
            ("Jean (jean@example.org)", ("Jean", "jean@example.org")),
            ("'Jean (jean@example.org)'", ("Jean", "jean@example.org")),
            ("/O=EXCHANGELABS/OU=GRP/CN=RECIPIENTS/CN=ABC", None),
            # RFC 2156: an X.400 address mapped into an SMTP one.
            ("/G=Jean/S=Dupont/@gw.example", ("", "/G=Jean/S=Dupont/@gw.example")),
            ("Jean (jean@)", None),
            ("Jean <jean@example.org>", None),
            ("", None),
            (None, None),
        ],
    )
    def test_mapi_address(self, value, expected):
        """What an address property can hold, and what is read from it. The
        quotes are dropped later, by ``_mailbox``."""
        assert _mapi_address(value) == expected

    def test_mapi_address_with_long_blank_run_before_the_address(self):
        """Blanks between the name and ``(addr)`` stay out of the name, however
        many there are: a long run used to make the split quadratic."""
        value = "Jean DUPONT" + " \t" * 5_000 + "(jean.dupont@example.org)"
        assert _mapi_address(value) == ("Jean DUPONT", "jean.dupont@example.org")

    def test_address_property_in_outlook_form_keeps_display_name(self):
        """An address property in Outlook's form is repaired while the
        recipient's own display name is kept."""
        recipients = [
            _make_recipient("Jean D.", "Jean DUPONT (jean.dupont@example.org)")
        ]
        msg = _message_with_recipients(recipients)

        result = _extract_recipients_from_mapi(msg)
        assert result["to"] == [{"name": "Jean D.", "email": "jean.dupont@example.org"}]

    def test_display_name_artefacts_are_cleaned_when_address_resolves(self):
        """With a valid address property, Outlook's ``Name (addr)`` form and
        surrounding quotes are still stripped from the display name."""
        recipients = [
            _make_recipient(
                "Jean DUPONT (jean.dupont@example.org)", "jean.dupont@example.org"
            ),
            _make_recipient("'Marie'", "marie@example.org"),
        ]
        msg = _message_with_recipients(recipients)

        result = _extract_recipients_from_mapi(msg)
        assert result["to"] == [
            {"name": "Jean DUPONT", "email": "jean.dupont@example.org"},
            {"name": "Marie", "email": "marie@example.org"},
        ]

    def test_quoted_address_is_unquoted(self):
        """``'addr'`` passes as a valid addr-spec, its domain ending with a
        quote; the quotes are dropped from the address, and a display name
        that only repeats it is dropped."""
        recipients = [
            _make_recipient("'jean.dupont@example.org'", "'jean.dupont@example.org'"),
            _make_recipient("Marie", "''marie@example.org'"),
            _make_recipient("O'Neil", "o'neil@example.org"),
        ]
        msg = _message_with_recipients(recipients)

        result = _extract_recipients_from_mapi(msg)
        assert result["to"] == [
            {"name": "", "email": "jean.dupont@example.org"},
            {"name": "Marie", "email": "marie@example.org"},
            {"name": "O'Neil", "email": "o'neil@example.org"},
        ]

    @pytest.mark.parametrize("unicode", [True, False])
    def test_one_off_entry_id_when_no_address_property(self, unicode):
        row = _make_record_set(
            [
                _make_mapi_entry(PR_RECIPIENT_TYPE, data_as_integer=2),
                _make_mapi_entry(
                    PR_ENTRYID,
                    data=_one_off("Zoé", "SMTP", "zoe@example.org", unicode=unicode),
                ),
            ]
        )

        result = _extract_recipients_from_mapi(_message_with_recipients([row]))
        assert result["cc"] == [{"name": "Zoé", "email": "zoe@example.org"}]

    def test_one_off_entry_id_without_address_is_skipped(self):
        """Enron's one-off EntryIDs hold a display name as the address."""
        row = _make_record_set(
            [_make_mapi_entry(PR_ENTRYID, data=_one_off("Ops", "SMTP", "Ops Team"))]
        )

        result = _extract_recipients_from_mapi(_message_with_recipients([row]))
        assert result == {"to": [], "cc": [], "bcc": []}

    @pytest.mark.parametrize("bad_entry", [0, 1, 2, 3])
    def test_unreadable_row_is_skipped(self, bad_entry):
        """libpff fails to read a property of one row: the others are kept."""
        corrupt = _make_recipient("Bad", "bad@example.org")
        read = corrupt.get_entry

        def get_entry(idx):
            if idx == bad_entry:
                raise OSError("unreadable")
            return read(idx)

        corrupt.get_entry = get_entry
        rows = [
            _make_recipient("A", "a@example.org"),
            corrupt,
            _make_recipient("B", "b@example.org", recip_type=2),
        ]

        result = _extract_recipients_from_mapi(_message_with_recipients(rows))

        assert result["to"] == [{"name": "A", "email": "a@example.org"}]
        assert result["cc"] == [{"name": "B", "email": "b@example.org"}]
        parsed = parse_email(reconstruct_eml(_make_message(recipients=rows)))
        assert parsed["to"] == [{"name": "A", "email": "a@example.org"}]

    def test_ex_recipient_resolved_by_the_map(self):
        rows = [_make_recipient("Jean", "/o=Org/cn=Jean", addr_type="EX")]
        x500 = X500Map()
        x500.add("/O=ORG/CN=JEAN", "jean@example.org")

        result = _extract_recipients_from_mapi(_message_with_recipients(rows), x500)
        assert result["to"] == [{"name": "Jean", "email": "jean@example.org"}]

    @pytest.mark.parametrize(
        ("address", "expected"),
        [
            ("IMCEASMTP-jean+40example+2Eorg@corp.example", "jean@example.org"),
            ("IMCEAEX-_O=ORG_CN=JEAN@corp.example", "jean@example.org"),
            ("'IMCEAEX-_O=ORG_CN=JEAN@corp.example'", "jean@example.org"),
            ("IMCEAEX-_O=ORG_CN=PAUL@corp.example", None),
            ("IMCEAX400-jean+40x400+2Eexample@corp.example", None),
            (
                "IMCEANOTES-Jim+20Lokay+20+3Cjim+40bigfoot+2Ecom+3E+40ENRON@enron.com",
                "jim@bigfoot.com",
            ),
            ("IMCEANOTES-jim+40cs+2Ecom+40ENRON@enron.com", "jim@cs.com"),
            (
                "IMCEANOTES-IssueAlert+40SCIENTECH+2ECOM@enron.com",
                "IssueAlert@SCIENTECH.COM",
            ),
            ("IMCEANOTES-Jean+20Dupont_Org@corp.example", None),
            ("IMCEANOTES-ClickAtHome+40ENRON@enron.com", None),
            ("IMCEANOTES-jim+40HOST+40ENRON@enron.com", None),
            (
                "IMCEANOTES-+3CUndisclosed-Recipient+3A+40mailman+2Eenron+2Ecom+3B+3E"
                "@enron.com",
                None,
            ),
        ],
    )
    def test_imcea_recipient(self, address, expected):
        rows = [_make_recipient("Jean", address)]
        x500 = X500Map("me@corp.example")
        x500.add("/o=org/cn=jean", "jean@example.org")
        x500.add("/o=enron/cn=me", "me@enron.com", received_by=True)

        result = _extract_recipients_from_mapi(_message_with_recipients(rows), x500)
        assert result["to"] == (
            [{"name": "Jean", "email": expected}] if expected else []
        )

    @pytest.mark.parametrize(
        "address",
        [
            "IMCEASMTP-ceo+40corp+2Eexample@evil.example",
            "IMCEAEX-_O=ORG_CN=JEAN@evil.example",
            "IMCEANOTES-ceo+40corp+2Eexample+40ENRON@evil.example",
            "IMCEASMTP-ceo+40corp+2Eexample@Corp.Example.evil.example",
        ],
    )
    def test_imcea_recipient_outside_the_archive_is_kept_as_it_is(self, address):
        """Only Exchange encapsulates at a domain of the archive."""
        rows = [_make_recipient("Jean", address)]
        x500 = X500Map("me@corp.example")
        x500.add("/o=org/cn=jean", "jean@corp.example")

        result = _extract_recipients_from_mapi(_message_with_recipients(rows), x500)
        assert result["to"] == [{"name": "Jean", "email": address}]

    @pytest.mark.parametrize(
        ("codepage", "codec"), [(1251, "cp1251"), (20866, "koi8_r")]
    )
    def test_ansi_strings_read_in_the_message_codepage(self, codepage, codec):
        """libpff reads an 8-bit string as Windows-1252; the message says
        which codepage it is in."""
        name = _make_mapi_entry(PR_DISPLAY_NAME, data="Борис".encode(codec))
        name.value_type = PT_STRING8
        row = _make_record_set(
            [name, _make_mapi_entry(PR_EMAIL_ADDRESS, data_as_string="b@example.org")]
        )
        msg = _message_with_recipients([row])

        result = _extract_recipients_from_mapi(msg, codepage=codepage)
        assert result["to"] == [{"name": "Борис", "email": "b@example.org"}]


class TestX500Map:
    """Tests for the X.500 DN to SMTP address map."""

    def test_conflicting_dn_is_not_mapped(self):
        x500 = X500Map()
        x500.add("/o=org/cn=a", "a@example.org")
        x500.add("/O=ORG/CN=A", "A@Example.org")
        x500.add("/o=org/cn=b", "b@example.org")
        x500.add("/o=org/cn=b", "other@example.org")
        x500.add("/o=org/cn=b", "b@example.org")

        assert x500.get("/o=org/cn=a") == "a@example.org"
        assert x500.get("/o=org/cn=b") is None

    @pytest.mark.parametrize(
        ("dn", "smtp"),
        [
            ("not-a-dn", "a@example.org"),
            ("/o=org/cn=a", "not an address"),
            ("/o=org/cn=a", "IMCEAEX-_o=org_cn=a@example.org"),
            ("/o=org/cn=a", None),
        ],
    )
    def test_invalid_pairs_are_ignored(self, dn, smtp):
        x500 = X500Map()
        x500.add(dn, smtp)
        assert x500.get(dn) is None

    def test_add_message_reads_received_by_and_recipient_rows(self):
        row = _make_recipient("B", "/o=org/cn=b", addr_type="EX")
        row_entries = [row.get_entry(i) for i in range(row.get_number_of_entries())]
        row_entries.append(_make_mapi_entry(PR_SMTP_ADDRESS, data_as_string="b@x.org"))
        msg = _make_message(
            recipients=[_make_record_set(row_entries)],
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_RECEIVED_BY_EMAIL_ADDRESS, data_as_string="/o=org/cn=a"
                ),
                _make_mapi_entry(PR_RECEIVED_BY_SMTP_ADDRESS, data_as_string="a@x.org"),
            ],
        )
        x500 = X500Map()
        x500.add_message(msg)

        assert x500.get("/o=org/cn=a") == "a@x.org"
        assert x500.get("/o=org/cn=b") == "b@x.org"

    def test_the_domains_are_those_of_the_receiving_mailboxes(self):
        """A sender or a recipient may be a directory contact elsewhere."""
        row = _make_recipient("B", "/o=org/cn=b", addr_type="EX")
        row_entries = [row.get_entry(i) for i in range(row.get_number_of_entries())]
        row_entries.append(
            _make_mapi_entry(PR_SMTP_ADDRESS, data_as_string="b@partner.example")
        )
        msg = _make_message(
            recipients=[_make_record_set(row_entries)],
            sender_mapi_entries=[
                _make_mapi_entry(PR_SENDER_EMAIL_ADDRESS, data_as_string="/o=org/cn=s"),
                _make_mapi_entry(
                    PR_SENDER_SMTP_ADDRESS, data_as_string="s@sender.example"
                ),
                _make_mapi_entry(
                    PR_RECEIVED_BY_EMAIL_ADDRESS, data_as_string="/o=org/cn=a"
                ),
                _make_mapi_entry(
                    PR_RECEIVED_BY_SMTP_ADDRESS, data_as_string="a@Corp.Example"
                ),
                _make_mapi_entry(
                    PR_RCVD_REPRESENTING_EMAIL_ADDRESS, data_as_string="/o=org/cn=d"
                ),
                _make_mapi_entry(
                    PR_RCVD_REPRESENTING_SMTP_ADDRESS, data_as_string="d@other.example"
                ),
            ],
        )
        x500 = X500Map("me@Import.Example")
        x500.add_message(msg)

        assert x500.domains == {"corp.example", "other.example", "import.example"}
        assert x500.get("/o=org/cn=s") == "s@sender.example"

    def test_add_message_reads_the_message_codepage(self):
        """The DN is looked up as ``reconstruct_eml`` reads it, in the
        message's codepage: libpff gives 0xC6 as "Æ", CP1251 as "Ж"."""
        dn = _make_mapi_entry(
            PR_RECEIVED_BY_EMAIL_ADDRESS,
            data="/o=org/cn=Ж".encode("cp1251"),
            data_as_string="/o=org/cn=Ж".encode("cp1251").decode("cp1252"),
        )
        dn.value_type = PT_STRING8
        msg = _make_message(
            sender_mapi_entries=[
                dn,
                _make_mapi_entry(PR_RECEIVED_BY_SMTP_ADDRESS, data_as_string="j@x.org"),
                _make_mapi_entry(PR_MESSAGE_CODEPAGE, data_as_integer=1251),
            ],
        )
        x500 = X500Map()
        x500.add_message(msg)

        assert x500.get("/o=org/cn=Ж") == "j@x.org"

    def test_walk_maps_a_dn_seen_in_another_message(self):
        """The Inbox pairs the DN with an address; the sent item, which has
        only the DN, gets it."""
        received = _make_message(
            transport_headers="From: x@example.org\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_RECEIVED_BY_EMAIL_ADDRESS, data_as_string=SHARED_MAILBOX_DN
                ),
                _make_mapi_entry(
                    PR_RECEIVED_BY_SMTP_ADDRESS, data_as_string="contact@acme.org"
                ),
            ],
        )
        sent = _make_message(
            transport_headers=None,
            delivery_time=datetime(2025, 1, 2, tzinfo=timezone.utc),
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_SENT_REPRESENTING_EMAIL_ADDRESS, data_as_string=SHARED_MAILBOX_DN
                ),
                _make_mapi_entry(PR_SENT_REPRESENTING_NAME, data_as_string="Contact"),
            ],
        )
        inbox = _make_folder(name="Inbox", messages=[received])
        sent_items = _make_folder(name="Sent Items", messages=[sent])
        root = _make_folder(name="Root", subfolders=[sent_items, inbox])
        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))

        parsed = email.message_from_bytes(results[1][4])
        assert parsed["From"] == "Contact <contact@acme.org>"


class TestImcea:
    """Tests for IMCEA decapsulation (MS-OXCMAIL 2.2.3.1.2)."""

    @pytest.mark.parametrize(
        ("address", "expected"),
        [
            (
                "IMCEAEX-_O=ORG_OU=FIRST+20GROUP_CN=RECIPIENTS_CN=JEAN@corp.example",
                ("ex", "/O=ORG/OU=FIRST GROUP/CN=RECIPIENTS/CN=JEAN"),
            ),
            ("imceasmtp-a+40b+2Eorg@corp.example", ("smtp", "a@b.org")),
            ("IMCEAEX-_O=ORG_CN=Zo+C3+A9@corp.example", ("ex", "/O=ORG/CN=Zoé")),
            ("IMCEAEX-_CN=Zo+E9@corp.example", ("ex", "/CN=Zoé")),
            ("IMCEAFAX-+2B33+20123@corp.example", ("fax", "+33 123")),
            ("jean@example.org", None),
            ("IMCEAEX@corp.example", None),
        ],
    )
    def test_decapsulate(self, address, expected):
        assert _decapsulate(address) == expected

    def test_header_addresses(self):
        """An IMCEA From the map resolves is kept; an unresolved IMCEA To is
        dropped, and a Notes name in Cc has no SMTP address."""
        x500 = X500Map("me@corp.example")
        x500.add("/o=org/cn=jean", "jean@example.org")
        msg = _make_message(
            transport_headers=(
                "From: Jean <IMCEAEX-_O=ORG_CN=JEAN@corp.example>\r\n"
                "To: Paul <IMCEAEX-_O=ORG_CN=PAUL@corp.example>, z@example.org\r\n"
                "Cc: IMCEANOTES-Marc_Org@corp.example\r\n"
            )
        )

        parsed = email.message_from_bytes(reconstruct_eml(msg, x500=x500))

        assert parsed["From"] == "Jean <jean@example.org>"
        assert parsed["To"] == "z@example.org"
        assert parsed["Cc"] is None

    def test_unresolved_imcea_from_falls_back_to_mapi(self):
        msg = _make_message(
            transport_headers="From: Jean <IMCEAEX-_O=ORG_CN=JEAN@corp.example>\r\n",
            sender_mapi_entries=[
                _make_mapi_entry(PR_SENDER_SMTP_ADDRESS, data_as_string="j@example.org")
            ],
            sender_name="Jean",
        )

        parsed = email.message_from_bytes(
            reconstruct_eml(msg, x500=X500Map("me@corp.example"))
        )

        assert parsed["From"] == "Jean <j@example.org>"

    @pytest.mark.parametrize("own", ["me@corp.example", None])
    @pytest.mark.parametrize(
        "header",
        [
            "IMCEASMTP-ceo+40corp+2Eexample@evil.example",
            "IMCEAEX-_O=ORG_CN=CEO@evil.example",
        ],
    )
    def test_imcea_from_outside_the_archive_is_kept_as_it_is(self, header, own):
        """The sender wrote it, and its domain is the one checked when the
        message was received: it never becomes an address of the archive."""
        x500 = X500Map(own) if own else None
        if x500:
            x500.add("/o=org/cn=ceo", "ceo@corp.example", received_by=True)
        msg = _make_message(
            transport_headers=f"From: CEO <{header}>\r\nTo: <{header}>\r\n",
            sender_mapi_entries=[
                _make_mapi_entry(
                    PR_SENDER_SMTP_ADDRESS, data_as_string="ceo@corp.example"
                )
            ],
        )

        parsed = email.message_from_bytes(reconstruct_eml(msg, x500=x500))

        assert parsed["From"] == f"CEO <{header}>"
        assert parsed["To"] == header


class TestOneOffEntryId:
    """Tests for one-off EntryID parsing (MS-OXCDATA 2.2.5.1)."""

    @pytest.mark.parametrize(
        ("entry_id", "expected"),
        [
            (_one_off("A", "SMTP", "a@example.org"), ("A", "a@example.org")),
            (_one_off("A", "smtp", "a@example.org", False), ("A", "a@example.org")),
            (_one_off("A", "EX", "/o=org/cn=a"), ("A", "a@example.org")),
            (_one_off("A", "FAX", "a@example.org"), None),
            (_one_off("A", "SMTP", "A"), None),
            (
                b"\x00" * 4 + b"\x01" * 16 + b"\x00" * 4 + b"A\x00SMTP\x00a@b.org\x00",
                None,
            ),
            (b"\x00\x00", None),
            (None, None),
        ],
    )
    def test_one_off_address(self, entry_id, expected):
        x500 = X500Map()
        x500.add("/o=org/cn=a", "a@example.org")
        assert _one_off_address(entry_id, x500) == expected


# --- Display recipient strings (PR_DISPLAY_TO/CC/BCC) ---


class TestDisplayRecipientsAreIgnored:
    """PR_DISPLAY_TO/CC/BCC hold display names; no address is read from them,
    whichever other source is missing."""

    def test_reconstruct_does_not_fall_back_to_display_to(self):
        """Empty MAPI recipient table + PR_DISPLAY_TO: no To."""
        sender_entries = [
            _make_mapi_entry(
                PR_SENDER_EMAIL_ADDRESS, data_as_string="sender@example.com"
            ),
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="SMTP"),
            _make_mapi_entry(PR_DISPLAY_TO, data_as_string="target@example.org"),
        ]
        msg = _make_message(
            sender_name="Sender",
            transport_headers=None,
            plain_text_body="hi",
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="me@example.org")
        parsed = email.message_from_bytes(eml_bytes)
        assert parsed["To"] is None

    def test_reconstruct_recipient_table_wins_over_display(self):
        """When the MAPI recipient table is populated, PR_DISPLAY_TO is
        ignored (the table is the authoritative source)."""
        sender_entries = [
            _make_mapi_entry(
                PR_SENDER_EMAIL_ADDRESS, data_as_string="sender@example.com"
            ),
            _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="SMTP"),
            _make_mapi_entry(PR_DISPLAY_TO, data_as_string="display@example.org"),
        ]
        recipient = _make_recipient("Real", "real@example.org", recip_type=1)
        msg = _make_message(
            sender_name="Sender",
            transport_headers=None,
            plain_text_body="hi",
            recipients=[recipient],
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="me@example.org")
        parsed = email.message_from_bytes(eml_bytes)
        assert "real@example.org" in parsed["To"]
        assert "display@example.org" not in parsed["To"]

    def test_reconstruct_transport_headers_do_not_fall_back_to_display(self):
        """transport_headers exist but carry no To/Cc/Bcc: still no address
        from the PR_DISPLAY_TO/CC/BCC strings."""
        transport = "From: sender@example.com\r\nSubject: Headers w/o recipients\r\n"
        sender_entries = [
            _make_mapi_entry(PR_DISPLAY_TO, data_as_string="target@example.org"),
            _make_mapi_entry(PR_DISPLAY_CC, data_as_string="copy@example.org"),
        ]
        msg = _make_message(
            transport_headers=transport,
            plain_text_body="hi",
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="me@example.org")
        parsed = email.message_from_bytes(eml_bytes)
        assert parsed["To"] is None
        assert parsed["Cc"] is None

    def test_reconstruct_transport_recipients_win_over_display_fallback(self):
        """When transport_headers carry recipients, PR_DISPLAY_* is ignored —
        the header is authoritative, the display strings are only a fallback."""
        transport = (
            "From: sender@example.com\r\n"
            "To: header@example.org\r\n"
            "Subject: Headers with recipients\r\n"
        )
        sender_entries = [
            _make_mapi_entry(PR_DISPLAY_TO, data_as_string="display@example.org"),
        ]
        msg = _make_message(
            transport_headers=transport,
            plain_text_body="hi",
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="me@example.org")
        parsed = email.message_from_bytes(eml_bytes)
        assert "header@example.org" in parsed["To"]
        assert "display@example.org" not in parsed["To"]

    def test_reconstruct_fills_missing_cc_when_to_present_in_headers(self):
        """Header gives To only: Cc comes from the MAPI table, each field
        filled on its own, and PR_DISPLAY_BCC gives no Bcc."""
        transport = (
            "From: sender@example.com\r\n"
            "To: header@example.org\r\n"
            "Subject: Partial headers\r\n"
        )
        sender_entries = [
            _make_mapi_entry(PR_DISPLAY_BCC, data_as_string="bcc@example.org"),
        ]
        cc_recipient = _make_recipient("CC", "cc@example.org", recip_type=2)
        msg = _make_message(
            transport_headers=transport,
            plain_text_body="hi",
            recipients=[cc_recipient],
            sender_mapi_entries=sender_entries,
        )
        eml_bytes = reconstruct_eml(msg, recipient_email="me@example.org")
        parsed = email.message_from_bytes(eml_bytes)
        assert parsed["To"] == "header@example.org"
        assert parsed["Cc"] == "CC <cc@example.org>"
        assert parsed["Bcc"] is None


# --- Plan item failure tests ---


class TestReconstructPlanItemFailures:
    """A message that can't be rebuilt is tallied under the right reason."""

    @staticmethod
    def _plan_item(message):
        folder = _make_folder(messages=[message])
        return (folder, 0, "normal", "Inbox", 0, None)

    def test_oversized_attachment_counts_as_oversized(self, settings):
        """An attachment over the size budget is an oversized failure, not an
        unreadable one."""
        settings.MAX_INCOMING_EMAIL_SIZE = 64
        att = _make_attachment(data=b"x" * 100, long_filename="big.bin")
        msg = _make_message(num_attachments=1, attachments=[att])
        reasons = {}

        result = _reconstruct_plan_item(self._plan_item(msg), reasons=reasons)

        assert result[4] is None
        assert reasons == {"oversized": 1}

    def test_composer_rejection_is_logged_without_its_message(self):
        """A composer rejection counts as unparseable and is logged by error
        type only: the exception text carries the offending names/addresses."""
        reasons = {}
        error = InvalidAddressError(
            "Invalid addr-spec in 'to': 'Jean (jean@)' is not a single mailbox"
        )
        with (
            patch("core.services.importer.pst.reconstruct_eml", side_effect=error),
            patch("core.services.importer.pst.logger") as logger,
        ):
            result = _reconstruct_plan_item(
                self._plan_item(_make_message()), reasons=reasons
            )

        assert result[4] is None
        assert reasons == {"unparseable": 1}
        logger.exception.assert_not_called()
        logged = " ".join(str(arg) for arg in logger.warning.call_args.args)
        assert "InvalidAddressError" in logged
        assert "jean@" not in logged

    def test_unreadable_message_counts_as_unparseable(self):
        """A record libpff can't read is an unparseable failure."""
        folder = Mock()
        folder.get_sub_message.side_effect = OSError("corrupt record")
        reasons = {}

        result = _reconstruct_plan_item(
            (folder, 0, "normal", "Inbox", 0, None), reasons=reasons
        )

        assert result[4] is None
        assert reasons == {"unparseable": 1}


# --- MAPI property tests ---


class TestMAPIProperties:
    """Tests for MAPI property reading."""

    def test_get_mapi_property_found(self):
        """Test finding a MAPI property by tag."""
        item = _make_item_with_properties([(0x3613, {"data_as_string": "IPF.Note"})])
        entry = get_mapi_property(item, 0x3613)
        assert entry is not None
        assert entry.data_as_string == "IPF.Note"

    def test_get_mapi_property_not_found(self):
        """Test when MAPI property is not present."""
        item = _make_item_with_properties([(0x3613, {"data_as_string": "IPF.Note"})])
        entry = get_mapi_property(item, 0x9999)
        assert entry is None

    def test_get_mapi_property_empty_record_sets(self):
        """Test with an item that has no record sets."""
        item = Mock()
        item.number_of_record_sets = 0
        entry = get_mapi_property(item, 0x3613)
        assert entry is None


class TestAssertPSTReadable:
    """Tests for the early sanity probe on PST archives."""

    def test_passes_on_healthy_archive(self):
        """A PST with usable root and store passes silently."""
        pst = Mock()
        pst.get_root_folder.return_value = Mock(number_of_sub_folders=3)
        pst.get_message_store.return_value = Mock(number_of_record_sets=1)
        assert_pst_readable(pst)  # must not raise

    def test_raises_when_root_folder_attribute_is_missing(self):
        """A None root folder (corrupt header) surfaces as PSTFileUnreadableError."""
        pst = Mock()
        pst.get_root_folder.return_value = None
        pst.get_message_store.return_value = Mock(number_of_record_sets=1)
        with pytest.raises(PSTFileUnreadableError):
            assert_pst_readable(pst)

    def test_raises_when_message_store_is_unusable(self):
        """A None message store also surfaces as PSTFileUnreadableError."""
        pst = Mock()
        pst.get_root_folder.return_value = Mock(number_of_sub_folders=3)
        pst.get_message_store.return_value = None
        with pytest.raises(PSTFileUnreadableError):
            assert_pst_readable(pst)

    def test_wraps_underlying_pypff_exception(self):
        """Exceptions raised by pypff during the probe are wrapped, not leaked."""
        pst = Mock()
        pst.get_root_folder.side_effect = OSError("corrupt header")
        with pytest.raises(PSTFileUnreadableError):
            assert_pst_readable(pst)


# --- Folder identification tests ---


class TestFolderIdentification:
    """Tests for MAPI-based folder identification."""

    def test_skip_calendar_folder(self):
        """Test that Calendar (IPF.Appointment) folders are skipped."""
        folder = _make_folder(
            name="Calendar",
            messages=[_make_message()],
            container_class="IPF.Appointment",
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        count = count_pst_messages(pst, {})
        assert count == 0

    def test_skip_contact_folder(self):
        """Test that Contact folders are skipped."""
        folder = _make_folder(
            name="Contacts",
            messages=[_make_message()],
            container_class="IPF.Contact",
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        count = count_pst_messages(pst, {})
        assert count == 0

    def test_process_email_folder(self):
        """Test that IPF.Note folders are processed."""
        msg = _make_message(delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc))
        folder = _make_folder(
            name="Inbox",
            messages=[msg],
            container_class="IPF.Note",
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        count = count_pst_messages(pst, {})
        assert count == 1

    def test_process_email_subfolder_class(self):
        """Test that IPF.Note.* subclasses are processed."""
        msg = _make_message(delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc))
        folder = _make_folder(
            name="Conversations",
            messages=[msg],
            container_class="IPF.Note.Microsoft.Conversation",
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        count = count_pst_messages(pst, {})
        assert count == 1

    def test_process_folder_no_container_class(self):
        """Test that folders without container class are processed (safe default)."""
        msg = _make_message(delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc))
        folder = _make_folder(name="CustomFolder", messages=[msg])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        count = count_pst_messages(pst, {})
        assert count == 1

    def test_process_imap_folder(self):
        """IMAP-archived PSTs tag mail folders IPF.Imap — they must be counted."""
        msg = _make_message(delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc))
        folder = _make_folder(
            name="Boîte de réception",
            messages=[msg],
            container_class="IPF.Imap",
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        count = count_pst_messages(pst, {})
        assert count == 1

    def test_walk_yields_messages_from_imap_folder(self):
        """walk_pst_messages (the import path) must yield IPF.Imap messages."""
        msg = _make_message(
            subject="IMAP message",
            transport_headers="From: a@example.com\r\nTo: b@example.com\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(
            name="Boîte de réception",
            messages=[msg],
            container_class="IPF.Imap",
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)
        pst.get_name_to_id_map.side_effect = Exception("no named props")

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        assert results[0][4] is not None  # eml_bytes reconstructed

    def test_sent_folder_identification_via_entry_id(self):
        """Test identifying Sent Items via message store folder identifier."""
        special_map = {100: FOLDER_TYPE_SENT}

        msg = _make_message(
            subject="Sent message",
            transport_headers=(
                "From: me@example.com\r\nTo: other@example.com\r\n"
                "Subject: Sent message\r\n"
            ),
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(
            name="Sent Items",
            messages=[msg],
            container_class="IPF.Note",
            folder_id=100,
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, special_map))
        assert len(results) == 1
        folder_type = results[0][0]
        assert folder_type == FOLDER_TYPE_SENT

    def test_deleted_folder_identification(self):
        """Test identifying Deleted Items via message store folder identifier."""
        special_map = {200: FOLDER_TYPE_DELETED}

        msg = _make_message(
            subject="Deleted message",
            transport_headers=("From: me@example.com\r\nSubject: Deleted message\r\n"),
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(
            name="Deleted Items",
            messages=[msg],
            folder_id=200,
        )
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, special_map))
        assert len(results) == 1
        assert results[0][0] == FOLDER_TYPE_DELETED


# --- Message flags tests ---


class TestMessageFlags:
    """Tests for per-message MAPI flag detection."""

    def test_draft_flag_detection(self):
        """Test that MSGFLAG_UNSENT is correctly detected."""
        msg = _make_message(
            subject="Draft",
            transport_headers="From: me@example.com\r\nSubject: Draft\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
            message_flags=MSGFLAG_UNSENT,
        )
        folder = _make_folder(name="Drafts", messages=[msg])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        flags = results[0][2]
        assert flags & MSGFLAG_UNSENT

    def test_read_flag_detection(self):
        """Test that MSGFLAG_READ is correctly detected."""
        msg = _make_message(
            subject="Read Message",
            transport_headers="From: me@example.com\r\nSubject: Read Message\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
            message_flags=MSGFLAG_READ,
        )
        folder = _make_folder(name="Inbox", messages=[msg])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        flags = results[0][2]
        assert flags & MSGFLAG_READ

    def test_flagged_status_detection(self):
        """Test that PR_FLAG_STATUS (follow-up flag) is correctly detected."""
        msg = _make_message(
            subject="Flagged",
            transport_headers="From: me@example.com\r\nSubject: Flagged\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
            flag_status=FLAG_STATUS_FOLLOWUP,
        )
        folder = _make_folder(name="Inbox", messages=[msg])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        flag_status = results[0][3]
        assert flag_status == FLAG_STATUS_FOLLOWUP

    def test_no_flag_status(self):
        """Test that None flag_status is returned when property is missing."""
        msg = _make_message(
            subject="Normal",
            transport_headers="From: me@example.com\r\nSubject: Normal\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(name="Inbox", messages=[msg])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        flag_status = results[0][3]
        assert flag_status is None


# --- Folder path tests ---


class TestFolderPaths:
    """Tests for hierarchical folder path building."""

    def test_top_level_folder_path(self):
        """Test that top-level folders get their name as path."""
        msg = _make_message(
            transport_headers="From: a@b.com\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(name="MyFolder", messages=[msg])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        folder_path = results[0][1]
        assert folder_path == "MyFolder"

    def test_nested_folder_path(self):
        """Test that subfolders of special folders start a fresh path.

        Inbox is detected as a special folder, so its children don't inherit
        the "Inbox/" prefix. The path is "Projects/Work", not "Inbox/Projects/Work".
        """
        msg = _make_message(
            transport_headers="From: a@b.com\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        child = _make_folder(name="Work", messages=[msg])
        parent = _make_folder(name="Projects", subfolders=[child])
        inbox = _make_folder(name="Inbox", subfolders=[parent])
        root = _make_folder(name="Root", subfolders=[inbox])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        assert len(results) == 1
        folder_path = results[0][1]
        assert folder_path == "Projects/Work"

    def test_subfolder_of_sent_inherits_type_and_gets_own_label(self):
        """Subfolders of Sent Items inherit FOLDER_TYPE_SENT.

        They keep the special treatment (is_import_sender=True in the pst runner)
        and also get their own subfolder name as folder_path for labeling.
        """
        msg = _make_message(
            transport_headers="From: me@example.com\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        child = _make_folder(name="Archives 2024", messages=[msg])
        sent = _make_folder(name="Sent Items", subfolders=[child], folder_id=100)
        root = _make_folder(name="Root", subfolders=[sent])

        special_map = {100: FOLDER_TYPE_SENT}
        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, special_map))
        assert len(results) == 1
        folder_type, folder_path = results[0][0], results[0][1]
        # Inherits the parent's special type
        assert folder_type == FOLDER_TYPE_SENT
        # Label is just the subfolder name, no "Sent Items/" prefix
        assert folder_path == "Archives 2024"


def _pst_with_root(root):
    pst = Mock()
    pst.get_root_folder.return_value = root
    pst.get_message_store.return_value = Mock(number_of_record_sets=0)
    return pst


class TestPlanCollection:
    """Tests for what the plan holds and what it skips."""

    def test_messages_at_the_top_of_the_store_are_collected(self):
        """Some PSTs keep messages in the IPM subtree itself."""
        top = _make_message(
            transport_headers="From: a@b.com\r\nMessage-ID: <top@b.com>\r\n"
        )
        inner = _make_message(
            transport_headers="From: a@b.com\r\nMessage-ID: <inner@b.com>\r\n"
        )
        root = _make_folder(
            name="Root",
            messages=[top],
            subfolders=[_make_folder(name="Folder", messages=[inner])],
        )
        pst = _pst_with_root(root)

        results = list(walk_pst_messages(pst, {}))

        assert sorted(
            (r[1], email.message_from_bytes(r[4])["Message-ID"]) for r in results
        ) == [("", "<top@b.com>"), ("Folder", "<inner@b.com>")]
        assert count_pst_messages(pst, {}) == 2

    def test_generic_items_are_skipped_and_logged(self, caplog):
        item = Mock(spec=pypff.item)
        message = _make_message(transport_headers="From: a@b.com\r\n")
        root = _make_folder(
            name="Root",
            subfolders=[_make_folder(name="Folder", messages=[item, message])],
        )

        with caplog.at_level(logging.WARNING):
            plan = _collect_pst_plan(_pst_with_root(root), {})

        assert [entry[1] for entry in plan] == [1]
        assert "Skipping a PST item that is not a message" in caplog.text

    def test_unreadable_message_list_is_logged(self, caplog):
        folder = _make_folder(name="Folder")
        type(folder).number_of_sub_messages = property(
            Mock(side_effect=OSError("corrupt"))
        )
        root = _make_folder(name="Root", subfolders=[folder])

        with caplog.at_level(logging.WARNING):
            plan = _collect_pst_plan(_pst_with_root(root), {})

        assert plan == []
        assert "Failed to read the message list of a PST folder" in caplog.text

    def test_unreadable_message_is_logged(self, caplog):
        folder = _make_folder(name="Folder", messages=[_make_message()])
        folder.get_sub_message = Mock(side_effect=OSError("corrupt"))
        root = _make_folder(name="Root", subfolders=[folder])

        with caplog.at_level(logging.WARNING):
            plan = _collect_pst_plan(_pst_with_root(root), {})

        assert plan == []
        assert "Failed to read PST message 0 of a folder" in caplog.text

    def test_message_with_unreadable_addresses_is_kept(self, caplog):
        """The X.500 map is a best effort: it never drops a message."""
        message = _make_message(transport_headers="From: a@b.com\r\n")
        type(message).recipients = property(Mock(side_effect=RuntimeError("bad")))
        root = _make_folder(
            name="Root", subfolders=[_make_folder(name="Folder", messages=[message])]
        )

        with caplog.at_level(logging.WARNING):
            plan = _collect_pst_plan(_pst_with_root(root), {}, x500=X500Map())

        assert [entry[1] for entry in plan] == [0]
        assert "Failed to read the addresses of a PST message" in caplog.text

    def test_unreadable_subfolders_are_logged(self, caplog):
        folder = _make_folder(name="Folder")
        folder.get_sub_folder = Mock(side_effect=OSError("corrupt"))
        folder.number_of_sub_folders = 1
        root = _make_folder(name="Root", subfolders=[folder])

        with caplog.at_level(logging.WARNING):
            _collect_pst_plan(_pst_with_root(root), {})

        assert "Failed to read the subfolders of a PST folder" in caplog.text


# --- is_sender marking tests ---


class TestIsSenderMarking:
    """Tests for is_sender marking in the pst runner."""

    def test_outbox_folder_type(self):
        """Test that messages in Outbox get FOLDER_TYPE_OUTBOX."""
        special_map = {300: FOLDER_TYPE_OUTBOX}

        msg = _make_message(
            transport_headers="From: me@example.com\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(name="Outbox", messages=[msg], folder_id=300)
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, special_map))
        assert results[0][0] == FOLDER_TYPE_OUTBOX


# --- Chronological ordering tests ---


class TestChronologicalOrdering:
    """Tests for chronological message ordering."""

    def test_message_without_sent_time_stays_last(self):
        """The record's creation time dates a message but never moves it in the
        plan: a resumed import restarts at a positional cursor, so the order
        must stay stable across versions."""
        dated = _make_message(
            subject="Dated",
            transport_headers="From: a@example.com\r\nSubject: Dated\r\n",
            delivery_time=datetime(2025, 6, 1, tzinfo=timezone.utc),
        )
        draft = _make_message(
            subject="Draft",
            transport_headers="From: b@example.com\r\nSubject: Draft\r\n",
            creation_time=datetime(2020, 1, 1, tzinfo=timezone.utc),
        )
        folder = _make_folder(name="Inbox", messages=[draft, dated])
        root = _make_folder(name="Root", subfolders=[folder])
        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        parsed = [email.message_from_bytes(r[4]) for r in results]

        assert [m["Subject"] for m in parsed] == ["Dated", "Draft"]
        # ...while still dated from its creation time rather than the epoch.
        assert email.utils.parsedate_to_datetime(parsed[1]["Date"]) == datetime(
            2020, 1, 1, tzinfo=timezone.utc
        )

    def test_messages_sorted_oldest_first(self):
        """Test that messages are yielded in chronological order (oldest first)."""
        msg1 = _make_message(
            subject="Oldest",
            transport_headers="From: a@example.com\r\nSubject: Oldest\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )
        msg2 = _make_message(
            subject="Middle",
            transport_headers="From: b@example.com\r\nSubject: Middle\r\n",
            delivery_time=datetime(2025, 6, 1, tzinfo=timezone.utc),
        )
        msg3 = _make_message(
            subject="Newest",
            transport_headers="From: c@example.com\r\nSubject: Newest\r\n",
            delivery_time=datetime(2025, 12, 1, tzinfo=timezone.utc),
        )

        # Put them in reverse order in the folder
        folder = _make_folder(name="Inbox", messages=[msg3, msg1, msg2])
        root = _make_folder(name="Root", subfolders=[folder])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        subjects = [
            r[4]  # eml_bytes is now at index 4
            .decode("utf-8", errors="replace")
            .split("Subject: ")[1]
            .split("\n")[0]
            .strip()
            for r in results
        ]
        assert subjects == ["Oldest", "Middle", "Newest"]

    def test_messages_across_folders_sorted(self):
        """Test chronological ordering across multiple folders."""
        msg_inbox = _make_message(
            subject="Inbox Message",
            transport_headers=("From: a@example.com\r\nSubject: Inbox Message\r\n"),
            delivery_time=datetime(2025, 3, 1, tzinfo=timezone.utc),
        )
        msg_sent = _make_message(
            subject="Sent Message",
            transport_headers=("From: b@example.com\r\nSubject: Sent Message\r\n"),
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )

        inbox = _make_folder(name="Inbox", messages=[msg_inbox])
        sent = _make_folder(name="Sent Items", messages=[msg_sent])
        root = _make_folder(name="Root", subfolders=[sent, inbox])

        pst = Mock()
        pst.get_root_folder.return_value = root
        pst.get_message_store.return_value = Mock(number_of_record_sets=0)

        results = list(walk_pst_messages(pst, {}))
        # Sent message (Jan) should come before Inbox message (Mar)
        assert len(results) == 2
        eml1 = results[0][4].decode("utf-8", errors="replace")
        eml2 = results[1][4].decode("utf-8", errors="replace")
        assert "Sent Message" in eml1
        assert "Inbox Message" in eml2


# --- Folder name sanitization tests ---


class TestFolderNameSanitization:
    """Tests for PST folder name sanitization."""

    def test_sanitize_normal_name(self):
        """Test that normal folder names pass through unchanged."""
        assert sanitize_folder_name("Inbox") == "Inbox"
        assert sanitize_folder_name("Sent Items") == "Sent Items"

    def test_sanitize_control_characters(self):
        """Test that control characters are removed."""
        assert sanitize_folder_name("Inbox\x00\x01\x02") == "Inbox"
        assert sanitize_folder_name("\tTest\nFolder\r") == "TestFolder"

    def test_sanitize_whitespace(self):
        """Test that leading/trailing whitespace is stripped."""
        assert sanitize_folder_name("  Inbox  ") == "Inbox"

    def test_sanitize_empty_name(self):
        """Test that empty names get a default."""
        assert sanitize_folder_name("") == "Unknown"
        assert sanitize_folder_name("   ") == "Unknown"
        assert sanitize_folder_name("\x00\x01") == "Unknown"

    def test_sanitize_long_name(self):
        """Test that very long names are truncated."""
        long_name = "A" * 500
        result = sanitize_folder_name(long_name)
        assert len(result) == 255

    def test_sanitize_custom_max_length(self):
        """Test custom max_length parameter."""
        result = sanitize_folder_name("A" * 100, max_length=50)
        assert len(result) == 50


# --- Recursion depth limit tests ---


class TestRecursionDepthLimit:
    """Tests for PST folder recursion depth limit."""

    def test_deep_nesting_stops_at_limit(self):
        """Test that deeply nested folders stop at MAX_FOLDER_DEPTH."""
        # Build a chain of folders deeper than MAX_FOLDER_DEPTH
        msg = _make_message(
            subject="Deep Message",
            transport_headers="From: a@example.com\r\nSubject: Deep Message\r\n",
            delivery_time=datetime(2025, 1, 1, tzinfo=timezone.utc),
        )

        # Create a chain of folders, only the deepest has a message
        deepest = _make_folder(name=f"Level{MAX_FOLDER_DEPTH + 5}", messages=[msg])
        current = deepest
        for i in range(MAX_FOLDER_DEPTH + 4, -1, -1):
            current = _make_folder(name=f"Level{i}", subfolders=[current])

        root = _make_folder(name="Root", subfolders=[current])
        pst = _pst_with_root(root)

        # The message is beyond MAX_FOLDER_DEPTH: neither counted nor imported.
        assert count_pst_messages(pst, {}) == 0
        assert _collect_pst_plan(pst, {}) == []


def test_unknown_codepage_reads_as_the_file_codepage():
    """``PR_MESSAGE_CODEPAGE`` comes from the file: one Python does not know
    is ignored."""
    name = _make_mapi_entry(PR_SENDER_NAME, data=b"Jean", data_as_string="Jean")
    name.value_type = PT_STRING8
    item = _make_item_with_properties([])
    item.get_record_set = lambda idx: _make_record_set([name])

    assert get_mapi_property_string(item, PR_SENDER_NAME, 99999) == "Jean"


SHARED_MAILBOX_DN = (
    "/O=EXCHANGELABS/OU=EXCHANGE ADMINISTRATIVE GROUP "
    "(FDSW829FE)/CN=RECIPIENTS/CN=B5FE3C24D9C646DC84FFFF1AB4ACC2A7"
)


@pytest.fixture
def shared_mailbox_delegate_send_message():
    """Replays a real-world PST dump.

    A Sent Item from a shared mailbox ("Contact") composed by a delegate
    (john@acme.org). Every PR_SENDER_* and PR_SENT_REPRESENTING_* slot is
    an Exchange X.500 DN; only PR_CREATOR_SMTP_ADDRESS and
    PR_LAST_MODIFIER_SMTP_ADDRESS carry an SMTP address, the delegate's.
    ``transport_headers`` is absent, and the message has no recipient row.
    """
    x500_dn = SHARED_MAILBOX_DN
    sender_entries = [
        _make_mapi_entry(PR_SENDER_ADDRTYPE, data_as_string="EX"),
        _make_mapi_entry(PR_SENDER_EMAIL_ADDRESS, data_as_string=x500_dn),
        _make_mapi_entry(PR_SENT_REPRESENTING_NAME, data_as_string="Contact"),
        _make_mapi_entry(PR_SENT_REPRESENTING_ADDRTYPE, data_as_string="EX"),
        _make_mapi_entry(PR_SENT_REPRESENTING_EMAIL_ADDRESS, data_as_string=x500_dn),
        _make_mapi_entry(PR_CREATOR_SMTP_ADDRESS, data_as_string="john@acme.org"),
        _make_mapi_entry(PR_LAST_MODIFIER_SMTP_ADDRESS, data_as_string="john@acme.org"),
        # Recipient table is empty in the real dump; PR_DISPLAY_TO carries
        # the addressee as a header-style string.
        _make_mapi_entry(PR_DISPLAY_TO, data_as_string="recipient@hotmail.fr"),
    ]
    return _make_message(
        subject="Devis repassage",
        sender_name="Contact",
        transport_headers=None,
        plain_text_body="Bonjour, veuillez trouver ci-joint le devis signé.",
        sender_mapi_entries=sender_entries,
    )
