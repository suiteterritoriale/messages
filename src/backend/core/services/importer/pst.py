"""PST file parsing utilities for message import.

Broad exception handling (W0718/C0302) is intentional: PST parsing relies on
the pypff C library which can raise arbitrary exceptions on malformed data.
Each field extraction must be individually guarded to maximise data recovery.
"""

# pylint: disable=broad-exception-caught,too-many-lines

import base64
import codecs
import hashlib
import re
import struct
import uuid
import zlib
from collections.abc import Callable, Generator
from datetime import datetime, timezone
from email import message_from_string

from django.conf import settings

import pypff
from celery.utils.log import get_task_logger
from jmap_email import (
    ComposeError,
    compose_email,
    is_valid_addr_spec,
    is_valid_content_id,
    is_valid_msg_id,
    parse_address,
    parse_addresses,
    parse_date,
    sent_at_to_datetime,
)
from jmap_email.types import EmailAddress

from core.mda.addresses import (
    UNKNOWN_SENDER,
    address_domain,
    ascii_lower,
    normalize_domain,
)
from core.mda.utils import ARCHIVE_COMPOSE_OPTIONS
from core.services.s3_seekable import BUFFER_NONE, S3SeekableReader

from .channel import ImportCancelled, write_state
from .utils import (
    FAILURE_OVERSIZED,
    FAILURE_UNPARSEABLE,
    beat,
    bump_reason,
    deliver,
    imports_storage,
    run_plan,
)

# A task logger (like the other importer modules) so each per-message line
# carries the ``run_import_task`` id, which ``run_import_task`` maps to its
# import channel when it starts.
logger = get_task_logger(__name__)

# MAPI property tags — message store
PR_CONTAINER_CLASS = 0x3613
PR_MESSAGE_FLAGS = 0x0E07
PR_IPM_SUBTREE_ENTRYID = 0x35E0
PR_IPM_SENTMAIL_ENTRYID = 0x35E4
PR_IPM_WASTEBASKET_ENTRYID = 0x35E3
PR_IPM_OUTBOX_ENTRYID = 0x35E2

# MAPI property tags, sender: who sent the message (MS-OXCMAIL Sender).
PR_SENDER_ENTRYID = 0x0C19
PR_SENDER_NAME = 0x0C1A
PR_SENDER_EMAIL_ADDRESS = 0x0C1F
PR_SENDER_SMTP_ADDRESS = 0x5D01
PR_SENDER_ADDRTYPE = 0x0C1E

# MAPI property tags, sent-representing: on whose behalf (MS-OXCMAIL From).
PR_SENT_REPRESENTING_ENTRYID = 0x0041
PR_SENT_REPRESENTING_NAME = 0x0042
PR_SENT_REPRESENTING_ADDRTYPE = 0x0064
PR_SENT_REPRESENTING_EMAIL_ADDRESS = 0x0065
PR_SENT_REPRESENTING_SMTP_ADDRESS = 0x5D02

# MAPI property tags: the mailbox that received the message. Read only to
# pair X.500 DNs with SMTP addresses.
PR_RECEIVED_BY_EMAIL_ADDRESS = 0x0076
PR_RECEIVED_BY_SMTP_ADDRESS = 0x5D07
PR_RCVD_REPRESENTING_EMAIL_ADDRESS = 0x0078
PR_RCVD_REPRESENTING_SMTP_ADDRESS = 0x5D08

# Codepage of the PT_STRING8 values of a message in an ANSI PST.
PR_MESSAGE_CODEPAGE = 0x3FFD

# MAPI property tags — recipients
PR_ENTRYID = 0x0FFF
PR_DISPLAY_NAME = 0x3001
PR_ADDRTYPE = 0x3002
PR_EMAIL_ADDRESS = 0x3003
PR_RECIPIENT_TYPE = 0x0C15
PR_SMTP_ADDRESS = 0x39FE

# MAPI value type of an 8-bit string, in the codepage of the message.
PT_STRING8 = 0x001E

# ProviderUID of a one-off EntryID (MS-OXCDATA 2.2.5.1), and its flag for
# UTF-16 strings (MAPI_UNICODE).
ONE_OFF_PROVIDER_UID = bytes.fromhex("812b1fa4bea310199d6e00dd010f5402")
ONE_OFF_UNICODE = 0x8000

# PR_RECIPIENT_TYPE values (MS-OXOMSG 2.2.3.1), under the mask that drops the
# 0x10000000 and 0x80000000 flags of a resend. 0 is the originator.
_RECIPIENT_KEYS = {1: "to", 2: "cc", 3: "bcc"}
RECIPIENT_TYPE_MASK = 0x0FFFFFFF

# MAPI property tags — attachments
PR_ATTACH_LONG_FILENAME = 0x3707
PR_ATTACH_FILENAME = 0x3704
PR_ATTACH_MIME_TAG = 0x370E
PR_ATTACH_CONTENT_ID = 0x3712
PR_ATTACH_METHOD = 0x3705

# MAPI property tags — flags
PR_FLAG_STATUS = 0x1090

# MAPI property tag — Internet Message-ID stored natively on the PST message,
# independent of transport_headers. Outlook populates it for received items
# and often for drafts; reading it lets us dedupe messages whose
# transport_headers were lost or never existed.
PR_INTERNET_MESSAGE_ID = 0x1035

# Name of the attachment holding a body Outlook stored only as RTF.
RTF_BODY_FILENAME = "message.rtf"

# The compressed RTF body (MS-OXRTFCP): a header, then the RTF, compressed or
# not. A compressed stream starts with the dictionary filled with this text.
PR_RTF_COMPRESSED = 0x1009
_LZFU_HEADER = struct.Struct("<4I")
_RTF_COMPRESSED = 0x75465A4C  # "LZFu"
_RTF_UNCOMPRESSED = 0x414C454D  # "MELA"
_LZFU_DICTIONARY = (
    b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\\f0\\fnil \\froman "
    b"\\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New "
    b"RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par "
    b"\\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx"
)

# Bumped whenever ``_collect_pst_plan`` orders or selects messages otherwise:
# a run resumed under another plan starts again from the first message.
# 2: messages at the top of the store are collected, bare items skipped.
PST_PLAN_VERSION = 2

# Attachment method values
ATTACH_BY_VALUE = 1
ATTACH_EMBEDDED_MSG = 5

# Message flag bits
MSGFLAG_READ = 0x1
MSGFLAG_UNSENT = 0x8

# Flag status values
FLAG_STATUS_FOLLOWUP = 2  # Flagged for follow-up

# Container class prefixes for folders that hold mail items (MAPI standard).
# IPF.Note — standard Outlook mail folders.
# IPF.Imap — IMAP accounts archived to PST keep this class on their mail
# folders (e.g. the inbox), so they must be treated as mail too.
EMAIL_CONTAINER_CLASS_PREFIXES = ("IPF.Note", "IPF.Imap")

# Maximum recursion depth for PST folder traversal
MAX_FOLDER_DEPTH = 50

# Folder types
FOLDER_TYPE_NORMAL = "normal"
FOLDER_TYPE_INBOX = "inbox"
FOLDER_TYPE_SENT = "sent"
FOLDER_TYPE_DELETED = "deleted"
FOLDER_TYPE_OUTBOX = "outbox"
FOLDER_TYPE_DRAFTS = "drafts"

# Regex to extract charset from HTML meta tags
_CHARSET_RE = re.compile(rb'<meta[^>]+charset=["\']?([^"\';>\s]+)', re.IGNORECASE)

# Python text codecs that are not charsets. ``punycode`` takes quadratic time.
_NOT_CHARSETS = frozenset(
    {"idna", "punycode", "raw-unicode-escape", "undefined", "unicode-escape"}
)


# Part of the UI contract: the imports list matches this marker in the run's
# error to show the dedicated "archive is corrupt, retrying will not help"
# message instead of the generic one (see imports-data-grid.tsx). Shared by
# every ``PSTFileUnreadableError`` raise site so the copies can't drift apart.
PST_UNREADABLE_MARKER = "PST_UNREADABLE"


class PSTFileUnreadableError(RuntimeError):
    """The PST file cannot be parsed.

    Raised when the archive is corrupt or its MAPI tree is missing the
    structures we need (root folder or message store). The wider importer
    pipeline catches this to surface a user-facing message distinct from
    the generic processing-error fallback.
    """


class OversizedAttachmentError(RuntimeError):
    """A PST attachment exceeds the per-message size budget.

    Raised out of ``reconstruct_eml`` so the whole message is counted as a
    visible failure (``_reconstruct_plan_item`` logs it and returns ``None``)
    rather than delivered without some attachments as an apparent success.
    """


def assert_pst_readable(pst_file) -> None:
    """Probe the PST for the structures the walk relies on.

    Some corrupt archives open without raising, then later fail deep in
    the traversal with an AttributeError on a NoneType. Touching the root
    folder and message store up-front turns those late, opaque failures
    into a single explicit error at task boot.
    """
    try:
        root = pst_file.get_root_folder()
        _ = root.number_of_sub_folders
        store = pst_file.get_message_store()
        _ = store.number_of_record_sets
    except Exception as exc:
        raise PSTFileUnreadableError(
            f"{PST_UNREADABLE_MARKER}: the archive is missing its root folder "
            "or message store (corrupt or truncated file)."
        ) from exc


def get_mapi_property(item, property_tag):
    """Get a MAPI property entry by tag from an item's record sets, or from a
    single record set (a row of the recipient table)."""
    if isinstance(item, pypff.record_set):
        record_sets = [item]
    else:
        record_sets = (
            item.get_record_set(i) for i in range(item.number_of_record_sets)
        )
    for record_set in record_sets:
        for entry_idx in range(record_set.get_number_of_entries()):
            entry = record_set.get_entry(entry_idx)
            if entry.entry_type == property_tag:
                return entry
    return None


def get_mapi_property_data(item, property_tag) -> bytes | None:
    """Get raw data bytes for a MAPI property."""
    entry = get_mapi_property(item, property_tag)
    if entry is not None:
        try:
            return entry.data
        except Exception as exc:
            logger.warning("Failed to read MAPI property 0x%04X: %s", property_tag, exc)
            return None
    return None


def get_mapi_property_integer(item, property_tag) -> int | None:
    """Get an integer value for a MAPI property."""
    entry = get_mapi_property(item, property_tag)
    if entry is not None:
        try:
            return entry.data_as_integer
        except Exception:
            return None
    return None


def get_mapi_property_string(item, property_tag, codepage=None) -> str | None:
    """Get a string value for a MAPI property.

    libpff reads a PT_STRING8 value in the codepage set for the whole file
    (Windows-1252); ``codepage``, the message's PR_MESSAGE_CODEPAGE, is used
    instead when Python knows it.
    """
    entry = get_mapi_property(item, property_tag)
    if entry is not None:
        codec = _codec(codepage)
        if codec:
            try:
                if entry.value_type == PT_STRING8:
                    return entry.data.decode(codec, errors="replace").rstrip("\x00")
            except Exception:
                logger.debug("Failed to decode MAPI property 0x%04X", property_tag)
        try:
            return entry.data_as_string
        except Exception:
            # Fall back to raw data decoded as utf-8
            try:
                raw = entry.data
                if isinstance(raw, bytes):
                    return raw.decode("utf-8", errors="replace").rstrip("\x00")
            except Exception:
                logger.debug("Failed to decode MAPI property 0x%04X", property_tag)
    return None


# Windows codepages Python does not know as "cp<number>".
_CODEPAGE_CODECS = {
    10000: "mac_roman",
    20127: "ascii",
    20866: "koi8_r",
    21866: "koi8_u",
    **{28590 + n: f"iso8859_{n}" for n in range(1, 10)},
    28603: "iso8859_13",
    28605: "iso8859_15",
    50220: "iso2022_jp",
    50221: "iso2022_jp",
    50222: "iso2022_jp",
    51932: "euc_jp",
    51936: "gb2312",
    51949: "euc_kr",
    52936: "hz",
    54936: "gb18030",
}


def _codec(codepage) -> str | None:
    """The Python codec of a Windows codepage number, or ``None``."""
    if not codepage:
        return None
    try:
        return codecs.lookup(_CODEPAGE_CODECS.get(codepage, f"cp{codepage}")).name
    except LookupError:
        return None


def _message_codepage(message) -> int | None:
    """PR_MESSAGE_CODEPAGE of a message, or ``None``."""
    return get_mapi_property_integer(message, PR_MESSAGE_CODEPAGE)


def _folder_id_from_entry_id(entry_id: bytes | None) -> int | None:
    """Extract the folder identifier from a MAPI entry ID.

    PST entry IDs are 24 bytes: 4 flags + 16 UID + 4 folder_id (LE uint32).
    The last 4 bytes match folder.get_identifier().
    """
    if entry_id and len(entry_id) >= 4:
        return struct.unpack_from("<I", entry_id, len(entry_id) - 4)[0]
    return None


def build_special_folder_map(pst_file) -> dict:
    """Build a mapping from folder identifiers to folder types.

    Reads PR_IPM_SENTMAIL_ENTRYID, PR_IPM_WASTEBASKET_ENTRYID, and
    PR_IPM_OUTBOX_ENTRYID from the message store, extracts the folder
    identifier from each entry ID, and maps it to a folder type.
    """
    special_map = {}
    try:
        store = pst_file.get_message_store()
        for tag, folder_type in [
            (PR_IPM_SENTMAIL_ENTRYID, FOLDER_TYPE_SENT),
            (PR_IPM_WASTEBASKET_ENTRYID, FOLDER_TYPE_DELETED),
            (PR_IPM_OUTBOX_ENTRYID, FOLDER_TYPE_OUTBOX),
        ]:
            entry_id = get_mapi_property_data(store, tag)
            folder_id = _folder_id_from_entry_id(entry_id)
            if folder_id is not None:
                special_map[folder_id] = folder_type
    except Exception:
        logger.debug("Could not read message store properties for special folder map")
    return special_map


# SourceWellKnownFolderType — named property from Microsoft's migration tools.
# GUID {9137a2fd-2fa5-4409-91aa-2c3ee697350a}, string name "SourceWellKnownFolderType".
# Present on PSTs exported via Exchange/O365 migration; absent from local Outlook PSTs.
_SOURCE_WKFT_GUID = "9137a2fd-2fa5-4409-91aa-2c3ee697350a"
_SOURCE_WKFT_NAME = "SourceWellKnownFolderType"
_SOURCE_WKFT_VALUES = {
    10: FOLDER_TYPE_INBOX,
    11: FOLDER_TYPE_SENT,
    12: FOLDER_TYPE_OUTBOX,
    14: FOLDER_TYPE_DELETED,
    17: FOLDER_TYPE_DRAFTS,
}


def _resolve_named_property_tag(pst_file, target_guid: str, target_name: str):
    """Resolve a string-named property to its NPID tag.

    Reads the Name-to-ID Map to find the property tag for a given
    (GUID, string_name) pair.  Returns the NPID (e.g. 0x8022) or None.
    """
    try:
        name_map = pst_file.get_name_to_id_map()
        rs = name_map.get_record_set(0)

        entry_stream = guid_stream = string_stream = None
        for e_idx in range(rs.get_number_of_entries()):
            entry = rs.get_entry(e_idx)
            tag = entry.entry_type
            if tag == 0x0002:
                guid_stream = entry.data
            elif tag == 0x0003:
                entry_stream = entry.data
            elif tag == 0x0004:
                string_stream = entry.data

        if not entry_stream or not guid_stream or not string_stream:
            return None

        target_name_lower = target_name.lower()

        for i in range(len(entry_stream) // 8):
            record = entry_stream[i * 8 : i * 8 + 8]
            dw_prop_id = struct.unpack_from("<I", record, 0)[0]
            word1 = struct.unpack_from("<H", record, 4)[0]
            w_prop_idx = struct.unpack_from("<H", record, 6)[0]

            n_bit = word1 & 0x01
            w_guid = (word1 >> 1) & 0x7FFF

            if n_bit != 1:
                continue  # Not a string-named property

            # Resolve GUID
            if w_guid < 3:
                continue  # PS_MAPI or PS_PUBLIC_STRINGS — not what we want
            guid_offset = (w_guid - 3) * 16
            if guid_offset + 16 > len(guid_stream):
                continue
            guid_str = str(
                uuid.UUID(bytes_le=guid_stream[guid_offset : guid_offset + 16])
            )
            if guid_str != target_guid:
                continue

            # Read string name (4-byte LE length prefix + UTF-16LE)
            if dw_prop_id + 4 > len(string_stream):
                continue
            str_len = struct.unpack_from("<I", string_stream, dw_prop_id)[0]
            if dw_prop_id + 4 + str_len > len(string_stream):
                continue
            prop_name = string_stream[dw_prop_id + 4 : dw_prop_id + 4 + str_len].decode(
                "utf-16-le", errors="replace"
            )

            if prop_name.lower() == target_name_lower:
                return 0x8000 + w_prop_idx

    except Exception:
        logger.debug("Failed to resolve named property %s", target_name)
    return None


def build_well_known_folder_map(pst_file, ipm_subtree) -> dict:
    """Build folder map from SourceWellKnownFolderType named property.

    This named property is set by Microsoft migration tools on Exchange/O365
    PSTs.  Returns a dict mapping folder identifier → folder type, or empty
    dict if the property is absent.
    """
    tag = _resolve_named_property_tag(pst_file, _SOURCE_WKFT_GUID, _SOURCE_WKFT_NAME)
    if tag is None:
        return {}

    wkft_map = {}
    try:
        for i in range(ipm_subtree.number_of_sub_folders):
            folder = ipm_subtree.get_sub_folder(i)
            val = get_mapi_property_integer(folder, tag)
            if val is not None and val in _SOURCE_WKFT_VALUES:
                wkft_map[folder.get_identifier()] = _SOURCE_WKFT_VALUES[val]
    except Exception:
        logger.debug("Failed to read SourceWellKnownFolderType from folders")
    return wkft_map


def _is_email_folder(folder) -> bool:
    """Check if a folder contains email items based on PR_CONTAINER_CLASS."""
    entry = get_mapi_property(folder, PR_CONTAINER_CLASS)
    if entry is None:
        # No container class set — treat as email folder (safe default)
        return True
    try:
        container_class = entry.data_as_string
        return container_class.startswith(EMAIL_CONTAINER_CLASS_PREFIXES)
    except Exception:
        logger.debug("Failed to read container class for folder")
    return True


def _get_folder_type(folder, special_folder_map: dict) -> str:
    """Determine the folder type by matching its identifier against the special folder map."""
    try:
        folder_id = folder.get_identifier()
        if folder_id in special_folder_map:
            return special_folder_map[folder_id]
    except Exception:
        logger.debug("Failed to get folder identifier")
    return FOLDER_TYPE_NORMAL


# Mapping of known Outlook default folder names (lowercased) to folder types.
# Used as fallback when MAPI entry ID properties are absent from the message store
# (PR_VALID_FOLDER_MASK bits not set). Only applied to direct children of the
# IPM subtree — these are always the standard Outlook special folders.
# fmt: off
_KNOWN_FOLDER_NAMES = {
    # Inbox
    "inbox": FOLDER_TYPE_INBOX,
    "boîte de réception": FOLDER_TYPE_INBOX,
    "posteingang": FOLDER_TYPE_INBOX,
    "bandeja de entrada": FOLDER_TYPE_INBOX,
    "posta in arrivo": FOLDER_TYPE_INBOX,
    "postvak in": FOLDER_TYPE_INBOX,
    "caixa de entrada": FOLDER_TYPE_INBOX,
    "a]receber": FOLDER_TYPE_INBOX,
    "входящие": FOLDER_TYPE_INBOX,
    "skrzynka odbiorcza": FOLDER_TYPE_INBOX,
    "doručená pošta": FOLDER_TYPE_INBOX,
    "beérkezett üzenetek": FOLDER_TYPE_INBOX,
    "indbakke": FOLDER_TYPE_INBOX,
    "innboks": FOLDER_TYPE_INBOX,
    "inkorg": FOLDER_TYPE_INBOX,
    "saapuneet": FOLDER_TYPE_INBOX,
    "gelen kutusu": FOLDER_TYPE_INBOX,
    "受信トレイ": FOLDER_TYPE_INBOX,
    "收件箱": FOLDER_TYPE_INBOX,
    "收件匣": FOLDER_TYPE_INBOX,
    "받은 편지함": FOLDER_TYPE_INBOX,
    "علبة الوارد": FOLDER_TYPE_INBOX,
    "דואר נכנס": FOLDER_TYPE_INBOX,
    "вхідні": FOLDER_TYPE_INBOX,
    "primite": FOLDER_TYPE_INBOX,
    # Sent Items
    "sent items": FOLDER_TYPE_SENT,
    "sent": FOLDER_TYPE_SENT,
    "éléments envoyés": FOLDER_TYPE_SENT,
    "gesendete elemente": FOLDER_TYPE_SENT,
    "gesendete objekte": FOLDER_TYPE_SENT,
    "elementos enviados": FOLDER_TYPE_SENT,
    "posta inviata": FOLDER_TYPE_SENT,
    "verzonden items": FOLDER_TYPE_SENT,
    "itens enviados": FOLDER_TYPE_SENT,
    "отправленные": FOLDER_TYPE_SENT,
    "отправленные элементы": FOLDER_TYPE_SENT,
    "elementy wysłane": FOLDER_TYPE_SENT,
    "odeslaná pošta": FOLDER_TYPE_SENT,
    "elküldött elemek": FOLDER_TYPE_SENT,
    "sendte elementer": FOLDER_TYPE_SENT,
    "skickade objekt": FOLDER_TYPE_SENT,
    "lähetetyt": FOLDER_TYPE_SENT,
    "gönderilmiş öğeler": FOLDER_TYPE_SENT,
    "送信済みアイテム": FOLDER_TYPE_SENT,
    "已发送邮件": FOLDER_TYPE_SENT,
    "寄件備份": FOLDER_TYPE_SENT,
    "보낸 편지함": FOLDER_TYPE_SENT,
    "العناصر المرسلة": FOLDER_TYPE_SENT,
    "פריטים שנשלחו": FOLDER_TYPE_SENT,
    "надіслані": FOLDER_TYPE_SENT,
    "trimise": FOLDER_TYPE_SENT,
    # Drafts
    "drafts": FOLDER_TYPE_DRAFTS,
    "brouillons": FOLDER_TYPE_DRAFTS,
    "entwürfe": FOLDER_TYPE_DRAFTS,
    "borradores": FOLDER_TYPE_DRAFTS,
    "bozze": FOLDER_TYPE_DRAFTS,
    "concepten": FOLDER_TYPE_DRAFTS,
    "rascunhos": FOLDER_TYPE_DRAFTS,
    "черновики": FOLDER_TYPE_DRAFTS,
    "wersje robocze": FOLDER_TYPE_DRAFTS,
    "koncepty": FOLDER_TYPE_DRAFTS,
    "piszkozatok": FOLDER_TYPE_DRAFTS,
    "kladder": FOLDER_TYPE_DRAFTS,
    "utkast": FOLDER_TYPE_DRAFTS,
    "luonnokset": FOLDER_TYPE_DRAFTS,
    "taslaklar": FOLDER_TYPE_DRAFTS,
    "下書き": FOLDER_TYPE_DRAFTS,
    "草稿": FOLDER_TYPE_DRAFTS,
    "임시 보관함": FOLDER_TYPE_DRAFTS,
    "مسودات": FOLDER_TYPE_DRAFTS,
    "טיוטות": FOLDER_TYPE_DRAFTS,
    "чернетки": FOLDER_TYPE_DRAFTS,
    "ciorne": FOLDER_TYPE_DRAFTS,
    # Outbox
    "outbox": FOLDER_TYPE_OUTBOX,
    "boîte d'envoi": FOLDER_TYPE_OUTBOX,
    "postausgang": FOLDER_TYPE_OUTBOX,
    "bandeja de salida": FOLDER_TYPE_OUTBOX,
    "posta in uscita": FOLDER_TYPE_OUTBOX,
    "postvak uit": FOLDER_TYPE_OUTBOX,
    "caixa de saída": FOLDER_TYPE_OUTBOX,
    "a]enviar": FOLDER_TYPE_OUTBOX,
    "исходящие": FOLDER_TYPE_OUTBOX,
    "skrzynka nadawcza": FOLDER_TYPE_OUTBOX,
    "pošta k odeslání": FOLDER_TYPE_OUTBOX,
    "postázandó üzenetek": FOLDER_TYPE_OUTBOX,
    "udbakke": FOLDER_TYPE_OUTBOX,
    "utboks": FOLDER_TYPE_OUTBOX,
    "utkorgen": FOLDER_TYPE_OUTBOX,
    "lähtevät": FOLDER_TYPE_OUTBOX,
    "giden kutusu": FOLDER_TYPE_OUTBOX,
    "送信トレイ": FOLDER_TYPE_OUTBOX,
    "发件箱": FOLDER_TYPE_OUTBOX,
    "寄件匣": FOLDER_TYPE_OUTBOX,
    "보낼 편지함": FOLDER_TYPE_OUTBOX,
    "علبة الصادر": FOLDER_TYPE_OUTBOX,
    "דואר יוצא": FOLDER_TYPE_OUTBOX,
    "вихідні": FOLDER_TYPE_OUTBOX,
    # Deleted Items
    "deleted items": FOLDER_TYPE_DELETED,
    "trash": FOLDER_TYPE_DELETED,
    "éléments supprimés": FOLDER_TYPE_DELETED,
    "gelöschte elemente": FOLDER_TYPE_DELETED,
    "gelöschte objekte": FOLDER_TYPE_DELETED,
    "elementos eliminados": FOLDER_TYPE_DELETED,
    "posta eliminata": FOLDER_TYPE_DELETED,
    "verwijderde items": FOLDER_TYPE_DELETED,
    "itens excluídos": FOLDER_TYPE_DELETED,
    "удалённые": FOLDER_TYPE_DELETED,
    "удаленные": FOLDER_TYPE_DELETED,
    "elementy usunięte": FOLDER_TYPE_DELETED,
    "odstraněná pošta": FOLDER_TYPE_DELETED,
    "törölt elemek": FOLDER_TYPE_DELETED,
    "slettet post": FOLDER_TYPE_DELETED,
    "slettede elementer": FOLDER_TYPE_DELETED,
    "borttagna objekt": FOLDER_TYPE_DELETED,
    "poistetut": FOLDER_TYPE_DELETED,
    "silinmiş öğeler": FOLDER_TYPE_DELETED,
    "削除済みアイテム": FOLDER_TYPE_DELETED,
    "已删除邮件": FOLDER_TYPE_DELETED,
    "刪除的郵件": FOLDER_TYPE_DELETED,
    "지운 편지함": FOLDER_TYPE_DELETED,
    "العناصر المحذوفة": FOLDER_TYPE_DELETED,
    "פריטים שנמחקו": FOLDER_TYPE_DELETED,
    "видалені": FOLDER_TYPE_DELETED,
}
# fmt: on


def _detect_folder_type_by_name(folder_name: str) -> str:
    """Detect folder type by matching folder name against known Outlook defaults.

    Only used as a fallback when MAPI entry ID properties are absent.
    Should only be applied to direct children of the IPM subtree.
    """
    return _KNOWN_FOLDER_NAMES.get(folder_name.lower().strip(), FOLDER_TYPE_NORMAL)


# When the message was sent or received: the import plan is ordered on these.
_SENT_TIME_ATTRS = ("delivery_time", "client_submit_time")
# The record's own times, a last resort for a ``Date``: they may only date the
# copy into the archive, but still beat having no date at all. Kept out of the
# plan ordering (a resumed import restarts at a positional cursor, so an
# order changed between versions needs a new ``PST_PLAN_VERSION``), and a
# message lacking a sent time
# (mostly a draft) is best imported last anyway: its parents already exist.
_RECORD_TIME_ATTRS = ("creation_time", "modification_time")


def _get_message_timestamp(
    message, attrs: tuple[str, ...] = _SENT_TIME_ATTRS
) -> datetime | None:
    """First tz-aware timestamp found among ``attrs``, or ``None``."""
    for attr in attrs:
        try:
            dt = getattr(message, attr)
        except Exception:
            logger.debug("Failed to read %s", attr)
            continue
        if isinstance(dt, datetime):
            # pypff can return naive datetimes; assume UTC so a mix of naive
            # and tz-aware values from one PST stays mutually comparable when
            # we sort chronologically (a bare compare would raise TypeError).
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
    return None


def _get_message_flags(message) -> int:
    """Get PR_MESSAGE_FLAGS from a message."""
    flags = get_mapi_property_integer(message, PR_MESSAGE_FLAGS)
    return flags if flags is not None else 0


def _get_flag_status(message) -> int | None:
    """Get PR_FLAG_STATUS from a message (follow-up flag)."""
    return get_mapi_property_integer(message, PR_FLAG_STATUS)


# Addresses come from MAPI address properties and from the address fields of
# the transport headers, never from a display name (PR_DISPLAY_NAME,
# sender_name, PR_DISPLAY_TO/CC/BCC): a display name is chosen by whoever sent
# the message, and ``"ceo@corp.example" <x@evil.example>`` would otherwise
# import as a message from the CEO.
#
# Outlook stores some one-off SMTP values as ``Display Name (addr@domain)``,
# sometimes wrapped in single quotes; that is repaired on address properties
# only, and the suffix is dropped from names.
# The name ends on a non-space so that only ``\s*`` takes the spaces before
# ``(``: with a bare ``.*?`` both could, and a long run of spaces would be
# rescanned from every position (quadratic on a crafted display name).
_OUTLOOK_DISPLAY_ADDRESS_RE = re.compile(
    r"^(?P<quote>['\"]?)(?P<name>(?:.*?\S)?)\s*\((?P<email>[^()\s]+)\)(?P=quote)$"
)


def _unquote(value: str) -> str:
    """Drop one pair of matching quotes Outlook wraps around a display name."""
    value = value.strip()
    if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
        return value[1:-1].strip()
    return value


def _unquote_address(addr: str) -> str | None:
    """Bare address Outlook wrapped in quotes, or ``None`` if it wasn't.

    Outlook quotes some addresses, sometimes twice and unevenly
    (``''a@b.fr'``). Such a value still passes as an addr-spec, as quotes are
    legal characters. A quote *ending* the address proves the wrapping is an
    artefact — no domain ends with one — so every surrounding quote is then
    dropped. Without it nothing is touched: a local part may legitimately
    start with a quote.
    """
    addr = addr.strip()
    if not addr.endswith(("'", '"')):
        return None
    bare = addr.strip("'\"")
    return bare if is_valid_addr_spec(bare) else None


def _split_outlook_display(value: str) -> tuple[str, str] | None:
    """Split Outlook's ``Name (addr)`` form into ``(name, addr)``, or ``None``
    when ``value`` isn't exactly that shape around a valid address."""
    match = _OUTLOOK_DISPLAY_ADDRESS_RE.match(value.strip())
    if match and is_valid_addr_spec(match["email"]):
        return match["name"].strip(), match["email"]
    return None


# An address Exchange encapsulated in SMTP (MS-OXCMAIL 2.1.3.1.8): "IMCEA",
# the original address type, "-", the encoded address, "@", a domain.
_IMCEA_RE = re.compile(r"(?i:imcea)(?P<type>[A-Za-z0-9]+)-(?P<encoded>[^@]*)@[^@]+")
_IMCEA_ESCAPE_RE = re.compile(rb"\+([0-9A-Fa-f]{2})")


def _decapsulate(address: str) -> tuple[str, str] | None:
    """``(address type, original address)`` of an IMCEA address, or ``None``.

    "_" stands for "/", and "+" with two hex digits for a byte (MS-OXCMAIL
    2.2.3.1.2); Exchange 2007 and later encode UTF-8.
    """
    match = _IMCEA_RE.fullmatch(address)
    if not match:
        return None
    raw = match["encoded"].replace("_", "/").encode("ascii", errors="replace")
    raw = _IMCEA_ESCAPE_RE.sub(lambda m: bytes([int(m[1], 16)]), raw)
    try:
        original = raw.decode("utf-8")
    except UnicodeDecodeError:
        original = raw.decode("latin-1")
    return ascii_lower(match["type"]), original


class X500Map:
    """The SMTP address of each X.500 DN the PST pairs with exactly one, and
    the domains of the archive.

    Exchange stores an internal mailbox by its DN (``/o=Org/ou=.../cn=...``),
    and the SMTP address only in some properties of some messages: on the
    received-by properties, on a recipient row, on the sender. A DN seen
    with two different SMTP addresses is not mapped.

    The domains of the archive are those of the mailboxes it was received
    by, and that of ``own_address``, the mailbox it is imported into. A
    sender or recipient DN may be a directory contact outside the archive.
    """

    PAIRS = (
        (PR_SENDER_EMAIL_ADDRESS, PR_SENDER_SMTP_ADDRESS),
        (PR_SENT_REPRESENTING_EMAIL_ADDRESS, PR_SENT_REPRESENTING_SMTP_ADDRESS),
        (PR_RECEIVED_BY_EMAIL_ADDRESS, PR_RECEIVED_BY_SMTP_ADDRESS),
        (PR_RCVD_REPRESENTING_EMAIL_ADDRESS, PR_RCVD_REPRESENTING_SMTP_ADDRESS),
    )
    RECEIVED_BY = (PR_RECEIVED_BY_EMAIL_ADDRESS, PR_RCVD_REPRESENTING_EMAIL_ADDRESS)

    def __init__(self, own_address: str | None = None):
        self._smtp: dict[str, str | None] = {}
        self.domains: set[str] = set()
        if own_address and is_valid_addr_spec(own_address):
            self.domains.add(normalize_domain(address_domain(own_address)))

    def add(self, dn: str | None, smtp: str | None, received_by: bool = False) -> None:
        """Record that ``dn`` has the address ``smtp``, and its domain when
        the archive was ``received_by`` it."""
        if not dn or not smtp:
            return
        key = ascii_lower(dn.strip())
        smtp = smtp.strip()
        if not key.startswith("/") or not _is_plain_address(smtp):
            return
        if received_by:
            self.domains.add(normalize_domain(address_domain(smtp)))
        known = self._smtp.setdefault(key, smtp)
        if known is not None and ascii_lower(known) != ascii_lower(smtp):
            self._smtp[key] = None

    def get(self, dn: str) -> str | None:
        """The SMTP address of ``dn``, or ``None``."""
        return self._smtp.get(ascii_lower(dn.strip()))

    def add_message(self, message) -> None:
        """Record the pairs a message and its recipient table hold, read in
        the message's codepage, as ``reconstruct_eml`` looks them up."""
        codepage = _message_codepage(message)
        for dn_tag, smtp_tag in self.PAIRS:
            self.add(
                get_mapi_property_string(message, dn_tag, codepage),
                get_mapi_property_string(message, smtp_tag, codepage),
                received_by=dn_tag in self.RECEIVED_BY,
            )
        for row in _recipient_rows(message):
            self.add(
                get_mapi_property_string(row, PR_EMAIL_ADDRESS, codepage),
                get_mapi_property_string(row, PR_SMTP_ADDRESS, codepage),
            )


def _is_plain_address(value: str) -> bool:
    """A valid addr-spec that is not IMCEA-encapsulated."""
    return is_valid_addr_spec(value) and not _IMCEA_RE.fullmatch(value)


# The Notes domain Notes appends to an internet address it routes: never
# dotted, so a plain internet address is left as it is.
_NOTES_DOMAIN_RE = re.compile(r"@[A-Za-z0-9_-]+$")


def _notes_internet_address(address: str) -> str | None:
    """The internet address in a Lotus Notes address, or ``None``.

    For mail to or from the internet, Notes writes the internet address,
    with or without a display name, then "@" and its own domain:
    ``Jim <jim@example.com>@ENRON``. A Notes name
    (``Jim Smith/Corp/Enron@ENRON``) holds none.
    """
    mailboxes = parse_addresses(_NOTES_DOMAIN_RE.sub("", address.strip()))
    if len(mailboxes) == 1 and "." in address_domain(mailboxes[0][1]):
        return mailboxes[0][1]
    return None


def _resolve_address(value: str, x500: X500Map | None = None) -> str | None:
    """The SMTP address ``value`` stands for, or ``None``.

    An X.500 DN, alone or IMCEA-encapsulated (``IMCEAEX-``), is looked up in
    ``x500``. An encapsulated SMTP address (``IMCEASMTP-``) is unwrapped, and
    so is the internet address of a Lotus Notes one (``IMCEANOTES-``). Any
    other encapsulated type (fax, X.400) has no SMTP address.

    Only at a domain of the archive (``X500Map.domains``): elsewhere the
    sender wrote it, and the address is kept as it is.
    ``IMCEASMTP-ceo+40corp+2Eexample@evil.example`` is no ``ceo@corp.example``.
    """
    value = _unquote_address(value) or value
    decapsulated = _decapsulate(value)
    if decapsulated and (
        x500 is None or normalize_domain(address_domain(value)) not in x500.domains
    ):
        return value if is_valid_addr_spec(value) else None
    if decapsulated:
        address_type, value = decapsulated
        if address_type == "notes":
            value = _notes_internet_address(value) or ""
        elif address_type not in ("ex", "smtp"):
            return None
    if value.startswith("/"):
        # An X.500 DN holds no "@": a value that does and is no DN the PST
        # knows is an SMTP address, an RFC 2156 X.400 one for instance
        # (``/G=Jean/S=Dupont/@gw.example``).
        smtp = x500.get(value) if x500 else None
        if smtp or "@" not in value:
            return smtp
    return value if _is_plain_address(value) else None


def _mapi_address(
    value: str | None, x500: X500Map | None = None
) -> tuple[str, str] | None:
    """Return ``(name, address)`` for the value of a MAPI address property, or
    ``None`` when it holds no address (an unknown X.500 DN, garbage).

    The value is an address, possibly with Outlook's artefacts: quotes around
    it, or the ``Name (addr)`` form, whose name is returned.
    """
    if not value:
        return None
    value = value.strip()
    split = None if is_valid_addr_spec(value) else _split_outlook_display(value)
    name, address = split or ("", value)
    resolved = _resolve_address(address, x500)
    return (name, resolved) if resolved else None


def _one_off_address(entry_id: bytes | None, x500: X500Map | None = None):
    """``(name, address)`` from a one-off EntryID (MS-OXCDATA 2.2.5.1), which
    carries a display name, an address type and an address, or ``None``."""
    if not entry_id or len(entry_id) < 24 or entry_id[4:20] != ONE_OFF_PROVIDER_UID:
        return None
    flags = struct.unpack_from("<H", entry_id, 22)[0]
    encoding = "utf-16-le" if flags & ONE_OFF_UNICODE else "latin-1"
    fields = entry_id[24:].decode(encoding, errors="replace").split("\x00")
    if len(fields) < 3 or ascii_lower(fields[1]) not in ("smtp", "ex"):
        return None
    found = _mapi_address(fields[2], x500)
    return (fields[0], found[1]) if found else None


def _clean_name(name: str | None, address: str) -> str:
    """A display name without Outlook's quotes and ``(addr)`` suffix, or
    ``""`` when it only repeats the address. Cut as ``Correspondent.name``:
    each character written in a header can take a millisecond."""
    name = name or ""
    split = _split_outlook_display(name)
    if split:
        name = split[0]
    name = _unquote(name)
    return "" if ascii_lower(name) == ascii_lower(address) else name[:255]


def _mailbox(name: str | None, address: str) -> EmailAddress:
    """The JMAP mailbox for an address read from MAPI or the transport
    headers, without the quotes Outlook puts around some."""
    address = _unquote_address(address) or address
    return {"name": _clean_name(name, address), "email": address}


UNKNOWN_SENDER_MAILBOX: EmailAddress = {
    "name": "Unknown Sender",
    "email": UNKNOWN_SENDER,
}


def _resolve_smtp_address(
    item, x500: X500Map | None = None, codepage=None
) -> tuple[str, str] | None:
    """Resolve ``(name, address)`` from the address properties of a recipient
    row, then from its one-off EntryID, or ``None``.

    Handles Exchange "EX" address types by checking PR_SMTP_ADDRESS first.
    """
    addr_type = get_mapi_property_string(item, PR_ADDRTYPE, codepage)
    # PR_ADDRTYPE is a MAPI address *kind* ("EX", "SMTP"), not an address.
    if addr_type and addr_type.upper() == "EX":  # pylint: disable=address-unicode-case
        # Exchange address: PR_EMAIL_ADDRESS is usually an X.500 DN.
        tags = (PR_SMTP_ADDRESS, PR_EMAIL_ADDRESS)
    else:
        tags = (PR_EMAIL_ADDRESS, PR_SMTP_ADDRESS)
    for tag in tags:
        found = _mapi_address(get_mapi_property_string(item, tag, codepage), x500)
        if found:
            return found
    return _one_off_address(get_mapi_property_data(item, PR_ENTRYID), x500)


def _mapi_mailbox(message, tags, name, x500, codepage) -> EmailAddress | None:
    """The mailbox of the first address found in ``tags`` (two address
    properties, then an EntryID), named ``name`` or the name stored with the
    address."""
    *address_tags, entry_id_tag = tags
    for tag in address_tags:
        found = _mapi_address(get_mapi_property_string(message, tag, codepage), x500)
        if found:
            break
    else:
        found = _one_off_address(get_mapi_property_data(message, entry_id_tag), x500)
    if found is None:
        return None
    salvaged_name, address = found
    return _mailbox(name or salvaged_name, address)


def _extract_sender_from_mapi(
    message, x500: X500Map | None = None, codepage=None
) -> tuple[EmailAddress | None, EmailAddress | None]:
    """``(from, sender)`` from the MAPI properties of the message.

    From is the mailbox the message was sent on behalf of (PR_SENT_
    REPRESENTING_*), Sender the one that sent it (PR_SENDER_*), kept only when
    it differs (MS-OXCMAIL 2.1.3.1.3, 2.1.3.1.4). Each is read from its SMTP address,
    then its address, then its one-off EntryID. PR_SENDER_NAME and
    PR_SENT_REPRESENTING_NAME are names only.
    """
    represented = _mapi_mailbox(
        message,
        (
            PR_SENT_REPRESENTING_SMTP_ADDRESS,
            PR_SENT_REPRESENTING_EMAIL_ADDRESS,
            PR_SENT_REPRESENTING_ENTRYID,
        ),
        get_mapi_property_string(message, PR_SENT_REPRESENTING_NAME, codepage),
        x500,
        codepage,
    )
    sender = _mapi_mailbox(
        message,
        (PR_SENDER_SMTP_ADDRESS, PR_SENDER_EMAIL_ADDRESS, PR_SENDER_ENTRYID),
        get_mapi_property_string(message, PR_SENDER_NAME, codepage),
        x500,
        codepage,
    )
    if represented is None or sender is None:
        return represented or sender, None
    if ascii_lower(sender["email"]) != ascii_lower(represented["email"]):
        return represented, sender
    return {**represented, "name": represented["name"] or sender["name"]}, None


def _extract_recipients_from_mapi(
    message, x500: X500Map | None = None, codepage=None
) -> dict[str, list[EmailAddress]]:
    """Extract To/Cc/Bcc recipients from MAPI recipient table.

    Returns dict with ``to`` / ``cc`` / ``bcc`` keys mapping to lists of
    JMAP ``EmailAddress`` entries.
    """
    result = {"to": [], "cc": [], "bcc": []}
    for index, recipient in enumerate(_recipient_rows(message)):
        try:
            recip_type = get_mapi_property_integer(recipient, PR_RECIPIENT_TYPE)
            # Resolve email address (handles EX vs SMTP). A recipient without
            # one is skipped: its display name is not an address.
            found = _resolve_smtp_address(recipient, x500, codepage)
            display_name = found and get_mapi_property_string(
                recipient, PR_DISPLAY_NAME, codepage
            )
        except OSError:
            # libpff could not read the row: the others are still read.
            logger.warning("Failed to read PST recipient %d", index)
            continue
        if recip_type is None:
            key = "to"
        else:
            key = _RECIPIENT_KEYS.get(recip_type & RECIPIENT_TYPE_MASK)
            if key is None:
                continue
        if found is None:
            continue
        salvaged_name, email_addr = found
        result[key].append(_mailbox(display_name or salvaged_name, email_addr))
    return result


def _recipient_rows(message) -> list:
    """The rows of a message's recipient table, one record set each."""
    try:
        table = message.recipients
        count = table.number_of_recipients if table is not None else 0
    except OSError:
        logger.warning("Failed to read a PST recipient table")
        return []
    rows = []
    for i in range(count):
        try:
            rows.append(table.get_recipient(i))
        except OSError:
            logger.warning("Failed to read PST recipient %d", i)
    return rows


def sanitize_folder_name(name: str, max_length: int = 255) -> str:
    """Sanitize a PST folder name for use as an IMAP label."""
    name = name.strip()
    # Remove control characters
    name = "".join(c for c in name if c.isprintable())
    return name[:max_length] if name else "Unknown"


def _decode_html_bytes(raw_html: bytes) -> str:
    """Decode HTML bytes, detecting encoding from meta charset tag.

    Falls back through common Outlook encodings before using utf-8 with replacement.
    """
    # Try to detect charset from HTML meta tag
    match = _CHARSET_RE.search(raw_html[:4096])
    if match:
        charset = match.group(1).decode("ascii", errors="ignore")
        try:
            if codecs.lookup(charset).name not in _NOT_CHARSETS:
                return raw_html.decode(charset)
        except (ValueError, LookupError):
            pass

    # Try UTF-8 first (most modern)
    try:
        return raw_html.decode("utf-8")
    except UnicodeDecodeError:
        pass

    # Try Windows-1252 (most common for Outlook)
    try:
        return raw_html.decode("cp1252")
    except UnicodeDecodeError:
        pass

    # Final fallback
    return raw_html.decode("utf-8", errors="replace")


def _apply_recipient_fallback_chain(
    message, jmap_data: dict, x500: X500Map | None = None, codepage=None
) -> None:
    """Fill missing To/Cc/Bcc from the MAPI recipient table.

    Common to both transport-headers and MAPI-only branches. PR_DISPLAY_TO,
    CC and BCC are not read: they hold display names (MS-OXOMSG), and a
    message with no recipient table imports without recipients.
    """
    if all(jmap_data.get(key) for key in ("to", "cc", "bcc")):
        return

    recipients = _extract_recipients_from_mapi(message, x500, codepage)
    for key in ("to", "cc", "bcc"):
        if not jmap_data.get(key) and recipients[key]:
            jmap_data[key] = recipients[key]


def _sanitize_message_id(raw: str | None) -> str | None:
    """Return ``raw`` stripped of brackets/whitespace if it's a valid msg-id.

    PST archives routinely carry Message-IDs that strict composition
    would reject (empty, missing '@', embedded whitespace, nested
    brackets). Falling back to MAPI / synthesis here keeps the importer
    "lenient parse, strict compose" contract from collapsing on a
    malformed archive. The shape predicate is owned by
    :func:`jmap_email.is_valid_msg_id` so this path stays in lockstep
    with the composer's strict check.
    """
    if not raw:
        return None
    candidate = raw.strip()
    if candidate.startswith("<") and candidate.endswith(">"):
        candidate = candidate[1:-1].strip()
    if not is_valid_msg_id(candidate):
        return None
    return candidate


def _extract_message_id_from_mapi(message) -> str | None:
    """Read the native Internet Message-ID stored on the PST message.

    Returns the value of PR_INTERNET_MESSAGE_ID stripped of surrounding
    angle brackets when it parses to a shape compose_email accepts, or
    None when the property is absent, empty, or malformed.
    """
    return _sanitize_message_id(
        get_mapi_property_string(message, PR_INTERNET_MESSAGE_ID)
    )


def _synthesize_message_id(message, recipient_email: str | None) -> str:
    """Build a deterministic Message-ID from stable MAPI properties.

    Used as last resort when no native Message-ID is available (typical of
    drafts and locally-composed items). Two re-imports of the same PST will
    produce the same value, allowing the inbound dedup check to skip them.

    The hash inputs are picked for stability across libpff reads: delivery
    and submit timestamps, sender, subject, body prefix, and attachment
    fingerprint. The recipient mailbox's domain is used as the host part so
    the synthesized ID stays scoped to this import.
    """
    parts: list[str] = []

    for attr in ("delivery_time", "client_submit_time"):
        try:
            value = getattr(message, attr, None)
            parts.append(value.isoformat() if value else "")
        except Exception:
            parts.append("")

    try:
        parts.append(message.subject or "")
    except Exception:
        parts.append("")

    try:
        parts.append(message.sender_name or "")
    except Exception:
        parts.append("")

    parts.append(get_mapi_property_string(message, PR_SENDER_SMTP_ADDRESS) or "")
    parts.append(get_mapi_property_string(message, PR_SENDER_EMAIL_ADDRESS) or "")

    # Body prefix — 1 KB is enough to disambiguate without making the hash
    # sensitive to small late-message edits (signature insertion, etc.).
    try:
        raw_text = message.plain_text_body
        if raw_text:
            if isinstance(raw_text, bytes):
                raw_text = raw_text.decode("utf-8", errors="replace")
            parts.append(raw_text[:1024])
    except Exception:
        logger.debug("Failed to read plain_text_body for Message-ID synthesis")

    # Attachment fingerprint — count + total declared size; reading the full
    # buffers would defeat the point of an O(1) Message-ID synthesis.
    try:
        num_attachments = int(message.number_of_attachments)
        total_size = 0
        for i in range(num_attachments):
            try:
                total_size += int(message.get_attachment(i).get_size())
            except Exception:
                logger.debug(
                    "Failed to read attachment %d size for Message-ID synthesis", i
                )
        parts.append(f"{num_attachments}:{total_size}")
    except Exception:
        parts.append("")

    digest = hashlib.sha256("\x00".join(parts).encode("utf-8")).hexdigest()[:32]

    domain = (recipient_email and address_domain(recipient_email)) or "localhost"
    return f"pst-synth-{digest}@{domain}"


def _archive_date(value: datetime | None) -> datetime | None:
    """``value`` if usable as the Date of an archived message, else None.

    None when out of range once in UTC, in the future, or before year 100
    (the composer refuses those, which would drop the message): the MAPI
    timestamps are better than the import time the inbound step would use.
    An offset with seconds (``+05:30:15``, ISO only) has no RFC 5322 form:
    such a date is returned in UTC.
    """
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        utc = value.astimezone(timezone.utc)
    except (OverflowError, ValueError):
        return None
    if utc > datetime.now(timezone.utc) or utc.year < 100 or value.year < 100:
        return None
    return value if value.utcoffset().total_seconds() % 60 == 0 else utc


class _CorruptRtfError(ValueError):
    """A PR_RTF_COMPRESSED value that does not decompress."""


def _decompress_rtf(data: bytes, budget: int) -> bytes:
    """The RTF a PR_RTF_COMPRESSED value holds (MS-OXRTFCP).

    Not ``message.rtf_body``: libpff allocates the size the header claims
    before reading anything. Raises :class:`OversizedAttachmentError` when
    that size exceeds ``budget``, and :class:`_CorruptRtfError` when the value
    is corrupt, as libpff does: a size, the CRC, or the end marker is wrong.
    """
    if len(data) < _LZFU_HEADER.size:
        raise _CorruptRtfError("truncated header")
    comp_size, raw_size, comp_type, crc = _LZFU_HEADER.unpack_from(data)
    if comp_size != len(data) - 4:
        raise _CorruptRtfError("compressed size mismatch")
    if raw_size > budget:
        raise OversizedAttachmentError(
            f"RTF body of {raw_size} bytes exceeds the per-message "
            f"budget ({budget} bytes)"
        )
    body = memoryview(data)[_LZFU_HEADER.size :]
    if comp_type == _RTF_UNCOMPRESSED:
        # Some writers give RAWSIZE the value of COMPSIZE, 12 bytes too many.
        if raw_size not in (len(body), len(body) + 12):
            raise _CorruptRtfError("size mismatch")
        return bytes(body)
    if comp_type != _RTF_COMPRESSED:
        raise _CorruptRtfError("unknown compression type")
    # The CRC-32 of zlib, without its initial and final inversions.
    if zlib.crc32(body, 0xFFFFFFFF) ^ 0xFFFFFFFF != crc:
        raise _CorruptRtfError("CRC mismatch")
    dictionary = bytearray(4096)
    dictionary[: len(_LZFU_DICTIONARY)] = _LZFU_DICTIONARY
    write = len(_LZFU_DICTIONARY)
    out = bytearray()
    pos = 0
    while pos < len(body):
        control = body[pos]
        pos += 1
        for bit in range(8):
            if pos >= len(body):
                break
            if not control & (1 << bit):
                out.append(body[pos])
                dictionary[write] = body[pos]
                write = (write + 1) % 4096
                pos += 1
                continue
            if pos + 2 > len(body):
                raise _CorruptRtfError("truncated reference")
            reference = body[pos] << 8 | body[pos + 1]
            pos += 2
            offset = reference >> 4
            if offset == write:
                if len(out) != raw_size:
                    raise _CorruptRtfError("size mismatch")
                return bytes(out)
            for _ in range((reference & 0xF) + 2):
                out.append(dictionary[offset])
                dictionary[write] = dictionary[offset]
                offset = (offset + 1) % 4096
                write = (write + 1) % 4096
        if len(out) > raw_size:
            raise _CorruptRtfError("longer than its size")
    raise _CorruptRtfError("no end marker")


def _rtf_body(message, budget: int) -> bytes | None:
    """The RTF body of a message, decompressed, or ``None``.

    Raises :class:`OversizedAttachmentError` when it exceeds ``budget``.
    """
    data = get_mapi_property_data(message, PR_RTF_COMPRESSED)
    if not isinstance(data, bytes) or not data:
        return None
    try:
        rtf = _decompress_rtf(data, budget)
    except _CorruptRtfError as exc:
        logger.warning("Failed to read the RTF body of a PST message: %s", exc)
        return None
    return rtf.rstrip(b"\x00") or None


def _header_mailboxes(values: list[str] | None, x500: X500Map | None) -> list:
    """The mailboxes of an address header's values, each with an SMTP
    address: one standing for an X.500 DN without a known SMTP address, a
    Notes name, or a fax or X.400 address, is dropped."""
    mailboxes = []
    for value in values or []:
        for name, address in parse_addresses(value):
            resolved = _resolve_address(address, x500)
            if resolved:
                mailboxes.append(_mailbox(name, resolved))
    return mailboxes


def _single_header_mailbox(
    values: list[str], x500: X500Map | None
) -> tuple[EmailAddress | None, bool]:
    """``(mailbox, ambiguous)`` for a field allowed once (From, Sender).

    The mailbox when the field is there once, holds exactly one mailbox, and
    its address resolves to an SMTP one. ``ambiguous`` when the field is
    repeated, or names a mailbox among other entries: a list, a group, or
    an entry that is no mailbox, as in ``victim@bank.example, <attacker@x``.
    A field that names no mailbox at all (an X.500 DN) is neither.
    """
    if len(values) > 1:
        return None, True
    if not values:
        return None, False
    name, address = parse_address(values[0])
    if not address:
        return None, bool(parse_addresses(values[0]))
    resolved = _resolve_address(address, x500)
    return (_mailbox(name, resolved) if resolved else None), False


def _set_senders_from_mapi(message, jmap_data: dict, x500, codepage) -> None:
    """Set From, and Sender when it differs, from the MAPI properties."""
    from_mailbox, sender = _extract_sender_from_mapi(message, x500, codepage)
    if from_mailbox:
        jmap_data["from"] = [from_mailbox]
    if sender:
        jmap_data["sender"] = [sender]


def reconstruct_eml(
    message,
    recipient_email: str | None = None,
    x500: X500Map | None = None,
) -> bytes:  # pylint: disable=too-many-branches
    """Convert a pypff message to RFC 5322 bytes.

    If transport_headers is available, uses those for threading headers.
    Otherwise, constructs headers from MAPI properties.
    Uses the ``jmap-email`` library's ``compose_email`` for MIME construction.

    ``recipient_email`` is the import target mailbox; its domain goes into a
    synthesized Message-ID. A message without a resolvable sender gets
    :data:`UNKNOWN_SENDER` (``compose_email`` rejects an empty ``from``).
    ``x500`` gives the SMTP address of the X.500 DNs of the PST.
    """
    # pylint: disable=too-many-locals,too-many-branches,too-many-statements
    jmap_data = {}
    extra_headers: list[dict[str, str]] = []
    codepage = _message_codepage(message)

    # Try to get original transport headers for threading-critical fields
    transport_headers = None
    try:
        transport_headers = message.transport_headers
    except Exception:
        logger.debug("Failed to read transport_headers")

    if transport_headers:
        parsed_headers = message_from_string(transport_headers)

        # From: Exchange rewrites internal/shared-mailbox senders as X.500
        # DNs ("/O=EXCHANGELABS/.../CN=..."), alone or IMCEA-encapsulated;
        # without an SMTP address for it, MAPI is read. A field naming
        # several mailboxes, or a mailbox among entries that are none, or
        # several From fields, has no single sender, and MAPI must not pick
        # one: the MBOX and EML imports read such a From the same way.
        header_from, ambiguous = _single_header_mailbox(
            parsed_headers.get_all("From") or [], x500
        )
        if ambiguous:
            logger.warning("PST message has no single From address")
            jmap_data["from"] = [UNKNOWN_SENDER_MAILBOX]
        elif header_from:
            jmap_data["from"] = [header_from]
            header_sender, _ambiguous = _single_header_mailbox(
                parsed_headers.get_all("Sender") or [], x500
            )
            if header_sender and ascii_lower(header_sender["email"]) != ascii_lower(
                header_from["email"]
            ):
                jmap_data["sender"] = [header_sender]
        else:
            _set_senders_from_mapi(message, jmap_data, x500, codepage)

        # To / Cc / Bcc: header values are authoritative when present.
        for header, key in (("To", "to"), ("Cc", "cc"), ("Bcc", "bcc")):
            mailboxes = _header_mailboxes(parsed_headers.get_all(header), x500)
            if mailboxes:
                jmap_data[key] = mailboxes

        # Subject
        subject = parsed_headers.get("Subject")
        if subject:
            jmap_data["subject"] = subject

        # sentAt: RFC 5322, or ISO 8601 as some exporters write it.
        date_str = str(parsed_headers.get("Date") or "")
        sent_at = _archive_date(parse_date(date_str) or sent_at_to_datetime(date_str))
        if sent_at is not None:
            jmap_data["sentAt"] = sent_at.isoformat()

        # Message-ID — header is preferred, but Exchange/O365 exports
        # sometimes strip it or carry a malformed value (empty, missing
        # '@', embedded whitespace) that compose_email's strict validator
        # would reject; fall back to MAPI and synthesis below in those
        # cases.
        message_id = _sanitize_message_id(parsed_headers.get("Message-ID"))
        if message_id:
            jmap_data["messageId"] = [message_id]

        # In-Reply-To and References — pass as custom headers to preserve
        # exact original values (the in_reply_to parameter on compose_email
        # would append to References, which we don't want for imports)
        in_reply_to_val = parsed_headers.get("In-Reply-To")
        if in_reply_to_val:
            extra_headers.append({"name": "In-Reply-To", "value": in_reply_to_val})

        references = parsed_headers.get("References")
        if references:
            extra_headers.append({"name": "References", "value": references})

    else:
        _set_senders_from_mapi(message, jmap_data, x500, codepage)

    # Recipients the transport headers lack come from the MAPI recipient table.
    _apply_recipient_fallback_chain(message, jmap_data, x500, codepage)

    # Subject — ensure set even if transport_headers didn't include it
    if "subject" not in jmap_data:
        try:
            if message.subject:
                jmap_data["subject"] = message.subject
        except Exception:
            logger.debug("Failed to read message subject")

    # Message-ID fallback chain — drafts and locally-composed items have no
    # transport_headers, and Exchange exports sometimes drop the header even
    # for received items. Without a Message-ID the inbound dedup check is
    # skipped and the same message gets imported again on every re-run.
    if "messageId" not in jmap_data:
        native_id = _extract_message_id_from_mapi(message)
        if native_id:
            jmap_data["messageId"] = [native_id]
        else:
            jmap_data["messageId"] = [_synthesize_message_id(message, recipient_email)]

    # ``sentAt`` fallback (no transport headers, or headers without a Date):
    # the composer is strict-by-design and rejects a missing Date header.
    # Take the record's own timestamps, and only when it has none log a
    # warning and use the Unix epoch rather than fail the whole message.
    if "sentAt" not in jmap_data:
        # The first timestamp that passes the same checks as a Date: a
        # crafted PST can carry a future or out-of-range one.
        timestamp = next(
            (
                usable
                for attr in _SENT_TIME_ATTRS + _RECORD_TIME_ATTRS
                if (usable := _archive_date(_get_message_timestamp(message, (attr,))))
                is not None
            ),
            None,
        )
        if timestamp is None and transport_headers:
            # Then the date the recipient's server stamped (topmost hop), as
            # the inbound step would: an epoch Date would hide it from there.
            received = parsed_headers.get_all("Received") or []
            if received and ";" in str(received[0]):
                stamped = " ".join(str(received[0]).rsplit(";", 1)[1].split())
                timestamp = _archive_date(parse_date(stamped))
        if timestamp is not None:
            jmap_data["sentAt"] = timestamp.isoformat()
        else:
            logger.warning("PST message has no resolvable Date; falling back to epoch")
            jmap_data["sentAt"] = "1970-01-01T00:00:00+00:00"

    # No sender resolvable: compose_email needs a From, and an address in a
    # real domain would make up a sender.
    if "from" not in jmap_data:
        logger.warning("PST message has no resolvable sender")
        jmap_data["from"] = [UNKNOWN_SENDER_MAILBOX]

    # Body parts
    try:
        raw_text = message.plain_text_body
        if raw_text:
            if isinstance(raw_text, bytes):
                raw_text = raw_text.decode("utf-8", errors="replace")
            jmap_data["textBody"] = [{"content": raw_text}]
    except Exception:
        logger.warning("Failed to read the text body of a PST message")
    try:
        raw_html = message.html_body
        if raw_html:
            if isinstance(raw_html, str):
                html_str = raw_html
            else:
                html_str = _decode_html_bytes(raw_html)
            jmap_data["htmlBody"] = [{"content": html_str}]
    except Exception:
        logger.warning("Failed to read the HTML body of a PST message")

    # Bound peak memory: never materialize an attachment (or the running total
    # of them) beyond the per-message size limit. A crafted PST could otherwise
    # hold a multi-GB attachment that OOMs the worker before ``deliver`` (which
    # would reject the oversized message anyway) ever gets to check the size.
    attachment_budget = settings.MAX_INCOMING_EMAIL_SIZE

    # A body stored only as RTF is kept as an attachment: the app shows no RTF.
    rtf_body = None
    if "textBody" not in jmap_data and "htmlBody" not in jmap_data:
        rtf_body = _rtf_body(message, attachment_budget)

    # Ensure at least an empty text body
    if "textBody" not in jmap_data and "htmlBody" not in jmap_data:
        jmap_data["textBody"] = [{"content": ""}]

    # Attachments
    attachments = []
    if rtf_body:
        attachment_budget -= len(rtf_body)
        attachments.append(
            {
                "content": base64.b64encode(rtf_body).decode("ascii"),
                "type": "application/rtf",
                "name": RTF_BODY_FILENAME,
                "disposition": "attachment",
            }
        )
    try:
        num_attachments = message.number_of_attachments
        for i in range(num_attachments):
            try:
                attachment = message.get_attachment(i)
                att_size = attachment.get_size()
                if att_size > attachment_budget:
                    # Fail the whole message visibly (it lands in failure_count
                    # via ``_reconstruct_plan_item``) rather than silently
                    # delivering a truncated copy as a "success" — deliver()
                    # would reject the assembled oversized EML anyway.
                    raise OversizedAttachmentError(
                        f"attachment of {att_size} bytes exceeds the remaining "
                        f"per-message budget ({attachment_budget} bytes)"
                    )
                att_data = attachment.read_buffer(att_size)
                attachment_budget -= len(att_data)

                # Skip empty / whitespace-only parts. DSN and read-receipt
                # reports routinely expose blank diagnostic parts (e.g. an empty
                # text/rfc822-headers) that libpff surfaces as attachments;
                # importing them yields 0-byte attachments that render as broken
                # in the UI while carrying no information.
                if not att_data or not att_data.strip():
                    logger.debug("Skipping empty attachment %d", i)
                    continue

                # Filename from MAPI properties
                filename = (
                    get_mapi_property_string(
                        attachment, PR_ATTACH_LONG_FILENAME, codepage
                    )
                    or get_mapi_property_string(
                        attachment, PR_ATTACH_FILENAME, codepage
                    )
                    or get_mapi_property_string(attachment, PR_DISPLAY_NAME, codepage)
                    or f"attachment_{i}"
                )

                # MIME type from MAPI property
                mime_type = get_mapi_property_string(attachment, PR_ATTACH_MIME_TAG)
                if not mime_type:
                    mime_type = "application/octet-stream"

                # text/rfc822-headers (the original-headers part of a DSN/read
                # receipt) composes fine but on re-parse the display parser
                # used to drop the body of this subtype, surfacing it as a
                # 0-byte attachment in the UI. The content is plain RFC822
                # header text, so normalize the label to text/plain, which
                # round-trips intact.
                if mime_type.split(";")[0].strip().lower() == "text/rfc822-headers":
                    mime_type = "text/plain"

                # Content-ID for inline images
                content_id = get_mapi_property_string(attachment, PR_ATTACH_CONTENT_ID)

                # Attachment method
                attach_method = get_mapi_property_integer(attachment, PR_ATTACH_METHOD)

                # Determine disposition. A Content-ID the composer refuses
                # would lose the whole message.
                disposition = "attachment"
                if attach_method == ATTACH_BY_VALUE and is_valid_content_id(content_id):
                    disposition = "inline"

                att_dict = {
                    "content": base64.b64encode(att_data).decode("ascii"),
                    "type": mime_type,
                    "name": filename,
                    "disposition": disposition,
                }
                if disposition == "inline":
                    att_dict["cid"] = content_id

                attachments.append(att_dict)
            except OversizedAttachmentError:
                raise
            except Exception:
                logger.warning("Failed to read attachment %d of a PST message", i)
    except OversizedAttachmentError:
        raise
    except Exception:
        logger.warning("Failed to read the attachment list of a PST message")

    if attachments:
        jmap_data["attachments"] = attachments

    if extra_headers:
        jmap_data["headers"] = extra_headers

    # PST is an archive: the Bcc list was in the original source file and we
    # are reconstructing the .eml for storage in the user's own mailbox, not
    # retransmitting. Preserve it.
    return compose_email(jmap_data, options=ARCHIVE_COMPOSE_OPTIONS)


def _find_ipm_subtree(pst_file):
    """Find the IPM subtree folder (the real top-level mail folder).

    Uses PR_IPM_SUBTREE_ENTRYID from the message store to locate the
    subtree. Falls back to the root folder if not found.
    """
    root = pst_file.get_root_folder()
    try:
        store = pst_file.get_message_store()
    except Exception:
        return root
    subtree_entry_id = get_mapi_property_data(store, PR_IPM_SUBTREE_ENTRYID)
    subtree_id = _folder_id_from_entry_id(subtree_entry_id)
    if subtree_id is not None:
        try:
            for i in range(root.number_of_sub_folders):
                child = root.get_sub_folder(i)
                if child.get_identifier() == subtree_id:
                    return child
        except Exception:
            logger.debug("Failed to locate IPM subtree folder")
    return root


def count_pst_messages(pst_file, special_folder_map: dict | None = None) -> int:
    """Recursively count email messages across all email folders in a PST file."""
    if special_folder_map is None:
        special_folder_map = build_special_folder_map(pst_file)

    count = 0
    start_folder = _find_ipm_subtree(pst_file)

    def _count_folder(folder, depth=0):
        nonlocal count
        if depth > MAX_FOLDER_DEPTH:
            logger.warning("Maximum folder depth exceeded in PST file")
            return
        if not _is_email_folder(folder):
            return
        try:
            count += folder.number_of_sub_messages
        except Exception:
            logger.debug("Failed to count sub_messages in folder")
        try:
            for i in range(folder.number_of_sub_folders):
                _count_folder(folder.get_sub_folder(i), depth + 1)
        except Exception:
            logger.debug("Failed to iterate sub_folders for counting")

    try:
        count += start_folder.number_of_sub_messages
    except Exception:
        logger.debug("Failed to count sub_messages in folder")
    try:
        for i in range(start_folder.number_of_sub_folders):
            _count_folder(start_folder.get_sub_folder(i))
    except Exception:
        logger.debug("Failed to iterate root sub_folders for counting")

    return count


def _collect_pst_plan(
    pst_file,
    special_folder_map: dict,
    on_progress: Callable[[], None] | None = None,
    x500: X500Map | None = None,
) -> list[tuple]:
    """Collect + chronologically sort every email message's locator in a PST.

    Returns ``(folder_ref, msg_idx, folder_type, folder_path, flags,
    flag_status)`` tuples, oldest-first (for threading). Only lightweight
    per-message metadata is read here — EML reconstruction is deferred to
    :func:`_reconstruct_plan_item` so only one message is ever held in memory.
    ``len()`` of the result is the authoritative message total. ``on_progress``
    is invoked periodically so the runner can beat its heartbeat through this
    (potentially long) traversal. ``x500``, when given, gets the X.500 DN and
    SMTP pairs of every message.
    """
    start_folder = _find_ipm_subtree(pst_file)

    # Build well-known folder type map from SourceWellKnownFolderType named
    # property (Exchange/O365 migration PSTs). Merges with entry-ID-based map,
    # with entry-ID taking priority.
    wkft_map = build_well_known_folder_map(pst_file, start_folder)
    merged_map = {**wkft_map, **special_folder_map}

    # (timestamp, folder_ref, msg_index, folder_type, folder_path, flags, flag_status)
    collected = []
    # Keep folder references alive to prevent GC from releasing pypff resources
    _folder_refs = []

    def _collect_messages(folder, folder_type, folder_path):
        _folder_refs.append(folder)
        try:
            for i in range(folder.number_of_sub_messages):
                if on_progress:
                    on_progress()
                try:
                    message = folder.get_sub_message(i)
                    # libpff gives a bare item for a type it does not know.
                    if isinstance(message, pypff.item) and not isinstance(
                        message, pypff.message
                    ):
                        logger.warning("Skipping a PST item that is not a message")
                        continue
                    flags = _get_message_flags(message)
                    flag_status = _get_flag_status(message)
                    timestamp = _get_message_timestamp(message)
                    if x500 is not None:
                        try:
                            x500.add_message(message)
                        except Exception:
                            logger.warning(
                                "Failed to read the addresses of a PST message"
                            )
                    collected.append(
                        (
                            timestamp,
                            folder,
                            i,
                            folder_type,
                            folder_path,
                            flags,
                            flag_status,
                        )
                    )
                except Exception:
                    logger.warning("Failed to read PST message %d of a folder", i)
        except ImportCancelled:
            # ``on_progress`` is the runner's beat(): a cancel raised there
            # must unwind the whole pre-scan, not be swallowed as a corrupt
            # folder — the worker would otherwise keep scanning (and holding
            # the run lock) for the rest of the archive.
            raise
        except Exception:
            logger.warning("Failed to read the message list of a PST folder")

    def _collect_folder(folder, folder_type, folder_path, depth=0):
        if depth > MAX_FOLDER_DEPTH:
            logger.warning("Maximum folder depth exceeded in PST file")
            return
        if not _is_email_folder(folder):
            return

        ft = _get_folder_type(folder, merged_map)
        if ft != FOLDER_TYPE_NORMAL:
            folder_type = ft

        _collect_messages(folder, folder_type, folder_path)

        # Children inherit the parent's folder_type (so they keep the special
        # treatment, e.g. is_import_sender for Sent subfolders) and build
        # hierarchical paths. Special folders are called with folder_path=""
        # so their children start from just their own name.
        try:
            for i in range(folder.number_of_sub_folders):
                child = folder.get_sub_folder(i)
                child_name = None
                try:
                    if child.name:
                        child_name = sanitize_folder_name(child.name)
                except Exception:
                    logger.debug("Failed to read subfolder name")
                if folder_path and child_name:
                    child_path = f"{folder_path}/{child_name}"
                else:
                    child_path = child_name or folder_path
                _collect_folder(child, folder_type, child_path, depth + 1)
        except ImportCancelled:
            raise
        except Exception:
            logger.warning("Failed to read the subfolders of a PST folder")

    # Messages at the top of the store, outside any folder of it.
    _collect_messages(start_folder, FOLDER_TYPE_NORMAL, "")
    try:
        for i in range(start_folder.number_of_sub_folders):
            subfolder = start_folder.get_sub_folder(i)
            name = "Inbox"
            try:
                if subfolder.name:
                    name = sanitize_folder_name(subfolder.name)
            except Exception:
                logger.debug("Failed to read root subfolder name")
            folder_type = _get_folder_type(subfolder, merged_map)
            # Fall back to name-based detection for direct children of
            # the IPM subtree (standard Outlook special folders).
            if folder_type == FOLDER_TYPE_NORMAL:
                folder_type = _detect_folder_type_by_name(name)
            # Special folders get empty path — their label comes from
            # folder_type, not folder_path. Their children build paths
            # starting from just their own name.
            folder_path = "" if folder_type != FOLDER_TYPE_NORMAL else name
            _collect_folder(subfolder, folder_type, folder_path)
    except ImportCancelled:
        raise
    except Exception:
        logger.warning("Failed to read the top folders of a PST")

    # Sort by timestamp (oldest first), None timestamps go last, then drop the
    # sort key — the caller only needs the locator + metadata.
    collected.sort(key=lambda x: (x[0] is None, x[0] or 0))
    return [item[1:] for item in collected]


def _reconstruct_plan_item(
    item,
    recipient_email: str | None = None,
    *,
    reasons: dict[str, int] | None = None,
    x500: X500Map | None = None,
) -> tuple[str, str, int, int | None, bytes | None]:
    """Reconstruct one plan item into ``(folder_type, folder_path, flags,
    flag_status, eml_bytes)``. ``eml_bytes`` is ``None`` when the message cannot
    be read from libpff or reconstruction raised — the caller counts those as
    failures rather than silently dropping them. When ``reasons`` is passed,
    each failure bumps its category (same out-param contract as ``deliver``).
    ``x500`` is passed to :func:`reconstruct_eml`."""
    folder_ref, msg_idx, folder_type, folder_path, flags, flag_status = item
    try:
        message = folder_ref.get_sub_message(msg_idx)
    except Exception:
        logger.warning("Failed to read message %d in folder %s", msg_idx, folder_path)
        bump_reason(reasons, FAILURE_UNPARSEABLE)
        return folder_type, folder_path, flags, flag_status, None
    try:
        eml_bytes = reconstruct_eml(message, recipient_email=recipient_email, x500=x500)
    except OversizedAttachmentError as exc:
        # An expected import outcome (the archive holds a message we refuse to
        # deliver), not a bug: count it as a failure without the Sentry-visible
        # traceback ``logger.exception`` would emit.
        logger.warning(
            "Skipping message %d in folder %s: %s", msg_idx, folder_path, exc
        )
        bump_reason(reasons, FAILURE_OVERSIZED)
        return folder_type, folder_path, flags, flag_status, None
    except ComposeError as exc:
        # Also an expected outcome: the composer refuses a malformed value from
        # the archive (recipient address, Content-ID…). Only the error type is
        # logged — its message echoes that value, i.e. names and addresses.
        logger.warning(
            "Skipping message %d in folder %s: rejected by the composer (%s)",
            msg_idx,
            folder_path,
            type(exc).__name__,
        )
        bump_reason(reasons, FAILURE_UNPARSEABLE)
        return folder_type, folder_path, flags, flag_status, None
    except Exception:
        logger.exception(
            "Failed to reconstruct EML for message %d in folder %s",
            msg_idx,
            folder_path,
        )
        bump_reason(reasons, FAILURE_UNPARSEABLE)
        return folder_type, folder_path, flags, flag_status, None
    return folder_type, folder_path, flags, flag_status, eml_bytes


def walk_pst_messages(
    pst_file,
    special_folder_map: dict,
    recipient_email: str | None = None,
) -> Generator[tuple[str, str, int, int | None, bytes | None], None, None]:
    """Walk all email messages in a PST, chronologically, yielding reconstructed
    EML one at a time. Thin composition of :func:`_collect_pst_plan` (metadata +
    sort) and :func:`_reconstruct_plan_item` (per-message reconstruction)."""
    x500 = X500Map(recipient_email)
    for item in _collect_pst_plan(pst_file, special_folder_map, x500=x500):
        yield _reconstruct_plan_item(item, recipient_email, x500=x500)


def _pst_labels_flags(folder_type, folder_path, message_flags, flag_status):
    """Map PST folder/message metadata to IMAP-style labels/flags/sender."""
    imap_flags = []
    if message_flags & MSGFLAG_READ:
        imap_flags.append("\\Seen")
    if message_flags & MSGFLAG_UNSENT or folder_type == FOLDER_TYPE_DRAFTS:
        imap_flags.append("\\Draft")
    if flag_status is not None and flag_status >= FLAG_STATUS_FOLLOWUP:
        imap_flags.append("\\Flagged")

    imap_labels = []
    if folder_type == FOLDER_TYPE_SENT:
        imap_labels.append("Sent")
    elif folder_type == FOLDER_TYPE_DELETED:
        imap_labels.append("Trash")
    elif folder_type == FOLDER_TYPE_OUTBOX:
        imap_labels.append("OUTBOX")
    elif folder_type in (FOLDER_TYPE_INBOX, FOLDER_TYPE_DRAFTS):
        pass
    elif folder_path:
        imap_labels.append(sanitize_folder_name(folder_path))
    if folder_path and folder_type != FOLDER_TYPE_NORMAL:
        imap_labels.append(sanitize_folder_name(folder_path))

    is_sender = folder_type in (FOLDER_TYPE_SENT, FOLDER_TYPE_OUTBOX)
    return imap_labels, imap_flags, is_sender


def run_pst(channel, state) -> tuple[int, int, int]:
    """Resumable PST pass: walk folders/messages, deliver from ``cursor``."""
    recipient = channel.mailbox
    file_key = (channel.settings or {})["import"]["file_key"]
    storage, s3_client = imports_storage()
    with S3SeekableReader(
        s3_client,
        storage.bucket_name,
        file_key,
        buffer_strategy=BUFFER_NONE,
        buffer_size=64 * 1024,
        buffer_count=2048,
    ) as reader:
        pst = pypff.file()
        try:
            pst.open_file_object(reader)
        except Exception as exc:
            # Same UI contract as ``assert_pst_readable``: a file that fails at
            # open (bad signature, truncated) must carry the marker too, not a
            # raw libpff error.
            raise PSTFileUnreadableError(
                f"{PST_UNREADABLE_MARKER}: the file is not a readable PST "
                "archive (invalid signature or truncated file)."
            ) from exc
        try:
            assert_pst_readable(pst)
            special_folder_map = build_special_folder_map(pst)
            # Building the plan is the long pre-scan: beat through it so a live
            # run keeps renewing its lock. len(plan) is the authoritative total,
            # so the progress bar reaches 100% (unlike a separate count that
            # over-counted unreadable messages).
            x500 = X500Map(str(recipient))
            plan = _collect_pst_plan(
                pst, special_folder_map, on_progress=lambda: beat(channel), x500=x500
            )
            if state.get("pst_plan") != PST_PLAN_VERSION:
                # A cursor saved under another plan would skip messages that
                # plan placed after it. Start again: a message delivered
                # already is found by its Message-ID, and counted again.
                state = write_state(
                    channel.id,
                    pst_plan=PST_PLAN_VERSION,
                    cursor=0,
                    success=0,
                    failure=0,
                    failure_reasons={},
                )

            def deliver_item(item, reasons):
                folder_type, folder_path, message_flags, flag_status, eml_bytes = (
                    _reconstruct_plan_item(
                        item,
                        recipient_email=str(recipient),
                        reasons=reasons,
                        x500=x500,
                    )
                )
                if eml_bytes is None:
                    # Couldn't rebuild a .eml from the PST record; the failure
                    # category was already tallied by _reconstruct_plan_item.
                    return False
                labels, flags, is_sender = _pst_labels_flags(
                    folder_type, folder_path, message_flags, flag_status
                )
                return deliver(
                    eml_bytes,
                    recipient,
                    channel,
                    imap_labels=labels,
                    imap_flags=flags,
                    is_sender=is_sender,
                    reasons=reasons,
                )

            return run_plan(channel, state, plan, deliver_item)
        finally:
            pst.close()
