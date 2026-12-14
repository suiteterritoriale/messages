# PST Import

This document describes how PST (Personal Storage Table) files are imported
into the application.

## Overview

PST files are the native file format for Microsoft Outlook mailboxes. The
import pipeline reads messages from a PST file stored in S3, converts them to
RFC 5322 (EML) format, and delivers them through the standard inbound message
pipeline with `is_import=True`.

**Entry point:** the `run_pst` runner in `core/services/importer/pst.py`
(dispatched by the resumable `run_import_task` in
`core/services/importer/tasks.py`; see
[imports.md](imports.md)).

## Architecture

```
S3 (message-imports bucket)
  │
  ▼
S3SeekableReader (block-aligned LRU cache)
  │
  ▼
pypff (libpff) ── reads PST B-tree structures
  │
  ▼
pst.py ── folder detection, message extraction, EML reconstruction
  │
  ▼
pst.run_pst ── runner: flag/label mapping, progress reporting, resume
  │
  ▼
deliver_inbound_message(is_import=True)
```

## S3 Seekable Reader

PST files are read directly from S3 without downloading to disk. The
`S3SeekableReader` class (`core/services/s3_seekable.py`) implements
a seekable file-like object backed by S3 range requests.

For PST files, the reader uses `BUFFER_NONE` strategy with a **block-aligned
LRU cache** — 64 KB blocks with up to 2048 cache slots (128 MB max). This
matches pypff's random-access pattern when traversing PST B-tree structures.

## Folder Detection

PST files contain a hierarchy of folders. Some are "special" folders (Inbox,
Sent Items, Drafts, etc.) that need specific handling during import. Detection
uses a **3-tier fallback strategy**:

### Tier 1: Message Store Entry IDs

The PST message store (`pst.get_message_store()`) may contain entry ID
properties that directly identify special folders:

| Property                      | Tag      | Folder         |
|-------------------------------|----------|----------------|
| `PR_IPM_SUBTREE_ENTRYID`     | `0x35E0` | IPM Subtree    |
| `PR_IPM_OUTBOX_ENTRYID`      | `0x35E2` | Outbox         |
| `PR_IPM_WASTEBASKET_ENTRYID` | `0x35E3` | Deleted Items  |
| `PR_IPM_SENTMAIL_ENTRYID`    | `0x35E4` | Sent Items     |

Each entry ID is 24 bytes. The last 4 bytes (LE uint32) contain the folder
identifier, which matches `folder.get_identifier()` from pypff.

`PR_VALID_FOLDER_MASK` (`0x35DF`) indicates which entry IDs are valid:

| Bit | Folder              |
|-----|---------------------|
| 0   | IPM Subtree         |
| 1   | Inbox               |
| 2   | Outbox              |
| 3   | Deleted Items       |
| 4   | Sent Items          |
| 7   | Finder / Search     |

In locally-created Outlook PSTs, all bits are typically set (`0xFF`) and Tier
1 detects all special folders. In Exchange/O365-exported PSTs, only some bits
may be set — for example `0x89` (subtree + wastebasket + finder only), meaning
Sent Items, Outbox, and Inbox entry IDs are absent and **Tier 1 only detects
Deleted Items**. The remaining folders must be detected by Tier 2 or 3.

| PST type                            | `PR_VALID_FOLDER_MASK` | Tier 1 detects         | Needs fallback for               |
|-------------------------------------|------------------------|------------------------|----------------------------------|
| Local Outlook                       | `0xFF`                 | All special folders    | Nothing                          |
| Exchange/O365 migration             | `0x89`                 | Deleted Items only     | Inbox, Sent, Outbox, Drafts      |
| Other/unknown                       | varies                 | Whatever IDs are valid | Anything missing                 |

### Tier 2: SourceWellKnownFolderType (Named Property)

PSTs exported by Microsoft's migration tools (Exchange/O365) contain a named
property that identifies special folders. This covers exactly the gap left by
Tier 1 on Exchange PSTs — Inbox, Sent Items, Outbox, and Drafts:

- **GUID:** `{9137a2fd-2fa5-4409-91aa-2c3ee697350a}`
- **Name:** `SourceWellKnownFolderType`

This is a named property, so its tag varies between PST files (resolved via
the Name-to-ID Map at NID `0x61`). The values are:

| Value | Folder Type    |
|-------|----------------|
| 10    | Inbox          |
| 11    | Sent Items     |
| 12    | Outbox         |
| 14    | Deleted Items  |
| 17    | Drafts         |

The resolution process:
1. Read the Entry Stream, GUID Stream, and String Stream from the
   Name-to-ID Map
2. Parse NAMEID records (8 bytes each) to find the one matching the target
   GUID + string name
3. Calculate the NPID: `0x8000 + wPropIdx`
4. Read that property tag from each folder

This tier is only available on Exchange/O365 migration PSTs. It is absent from
locally-created Outlook PSTs (which have all entry IDs via Tier 1 anyway).

### Tier 3: Folder Name Matching

As a final fallback, folder names are matched against a dictionary of known
Outlook default folder names in multiple languages (English, French, German,
Spanish, Italian, Dutch, Portuguese, Russian, Polish, Czech, Hungarian, Danish,
Norwegian, Swedish, Finnish, Turkish, Japanese, Chinese, Korean, Arabic,
Hebrew, Ukrainian, Romanian).

This matching is only applied to **direct children of the IPM subtree** to
avoid false positives on user-created subfolders with coincidental names.

### Detection Priority

For each folder, detection is attempted in this order:
1. Entry ID match (Tier 1) — highest priority
2. SourceWellKnownFolderType match (Tier 2)
3. Folder name match (Tier 3) — only for IPM subtree direct children
4. Normal folder (no special handling)

## IPM Subtree

The "Top of Personal Folders" wrapper folder is skipped by locating the IPM
subtree via `PR_IPM_SUBTREE_ENTRYID` on the message store. All folder
iteration starts from the IPM subtree, not the root folder. This excludes
internal folders like "Freebusy Data", "Search Root", etc. Messages stored in
the IPM subtree itself are imported like those of a normal folder at the top.

## Message Processing

### EML Reconstruction

Each pypff message is converted to RFC 5322 format by `reconstruct_eml()`:

1. **Transport headers** (if available): Used for threading headers
   (`Message-ID`, `In-Reply-To`, `References`), sender, recipients, date
2. **MAPI properties** (fallback): From and Sender from the `PR_SENT_REPRESENTING_*`
   and `PR_SENDER_*` properties, recipients from the recipient table, date from
   `delivery_time` / `client_submit_time`
3. **Body**: Plain text and/or HTML body. A message whose body Outlook stored
   only as RTF gets an empty text body and the RTF as a `message.rtf`
   attachment (`application/rtf`). The importer decompresses
   `PR_RTF_COMPRESSED` itself (MS-OXRTFCP), not with libpff's `rtf_body`,
   which allocates the size the header claims before reading. A claimed size
   over `MAX_INCOMING_EMAIL_SIZE` fails the message; a corrupt body (CRC,
   sizes, end marker) is logged and left out, as libpff refuses it.
   Uncompressed bodies, which libpff refuses, are kept.
4. **Attachments**: Filenames from `PR_ATTACH_LONG_FILENAME` / `PR_ATTACH_FILENAME`
   MAPI properties, with MIME type from `PR_ATTACH_MIME_TAG`

### Address Resolution

Addresses come from the transport headers and from MAPI address properties,
never from a display name (`sender_name`, `PR_DISPLAY_NAME`,
`PR_DISPLAY_TO/CC/BCC`): whoever wrote the message chose those.

Without a From in the transport headers, the From and Sender follow
MS-OXCMAIL 2.1.3.1.3 and 2.1.3.1.4:
- **From** is the mailbox the message was sent on behalf of:
  `PR_SENT_REPRESENTING_SMTP_ADDRESS`, then `PR_SENT_REPRESENTING_EMAIL_ADDRESS`,
  then the one-off `PR_SENT_REPRESENTING_ENTRYID`.
- **Sender** is the mailbox that sent it: `PR_SENDER_SMTP_ADDRESS`, then
  `PR_SENDER_EMAIL_ADDRESS`, then the one-off `PR_SENDER_ENTRYID`. It is
  written only when it differs from From, and is the From when there is no
  sent-representing address.

With a From in the transport headers, a single `Sender` header naming another
mailbox is kept. A From header repeated, or naming a mailbox next to other
entries (a list, a group, `victim@bank.example, <attacker@x`), gives
`unknown@sender.invalid`, as the MBOX and EML imports read it; such a Sender
header is left out.

`PR_CREATOR_SMTP_ADDRESS` and `PR_LAST_MODIFIER_SMTP_ADDRESS` are not read:
the last modifier can be the mailbox owner. A message with no From gets
`unknown@sender.invalid`.

To, Cc and Bcc the transport headers lack come from the recipient table
(`message.recipients`): `PR_SMTP_ADDRESS` first for an EX recipient,
`PR_EMAIL_ADDRESS` first otherwise, then the row's one-off `PR_ENTRYID`. A
recipient with none is skipped.

**Exchange addresses.** Exchange stores an internal mailbox by its X.500 DN
(`/o=Org/ou=.../cn=Recipients/cn=jdoe`), and in the transport headers by an
IMCEA address (`IMCEAEX-_o=Org_ou=..._cn=jdoe@domain`, MS-OXCMAIL 2.1.3.1.8):
- While building the plan, the importer records each DN the PST pairs with
  an SMTP address: `PR_SENDER_*`, `PR_SENT_REPRESENTING_*`, `PR_RECEIVED_BY_*`
  and `PR_RCVD_REPRESENTING_*` pairs, and EX rows of the recipient tables. A DN
  paired with two different addresses is not recorded.
- A DN, alone in a MAPI property or in an `IMCEAEX` address, takes its
  recorded SMTP address. In a transport header a bare DN is no address and is
  dropped. A value starting with `/` and holding an `@` that is no recorded DN
  is an SMTP address (RFC 2156 X.400, `/G=Jean/S=Dupont/@gw.example`).
- An `IMCEASMTP` address is unwrapped. An `IMCEANOTES` address gives the
  internet address Lotus Notes wrote with its own domain appended
  (`Jim <jim@example.com>@ENRON`); a Notes name (`Jim Smith/Corp/Enron@ENRON`)
  has none. Other IMCEA types (fax, X.400) have no SMTP address.
- All of this only for an IMCEA address at a domain of the archive: that of
  a `PR_RECEIVED_BY_*` or `PR_RCVD_REPRESENTING_*` SMTP address, or of the
  mailbox imported into. Elsewhere the sender wrote it and it is kept as it
  is: `IMCEASMTP-ceo+40corp+2Eexample@evil.example` would otherwise import as
  `ceo@corp.example`, while `evil.example` is the domain checked on receipt.
  Sender and recipient DNs are left out: one may be a directory contact of
  another domain.
- A header address without an SMTP address is dropped; a header From without
  one falls back to MAPI.

**ANSI PSTs.** libpff reads 8-bit MAPI strings in the codepage of the whole
file (Windows-1252). Display names, address properties (the DN and SMTP pairs
recorded while building the plan too) and attachment filenames are read in the
message's `PR_MESSAGE_CODEPAGE` instead, as libpff does for the subject and
bodies.

**Resume.** A run resumes at a position in the plan, saved with
`PST_PLAN_VERSION`. A position saved under another version, by a run the
deploy of a new plan interrupted, is dropped: the import starts again from
the first message, and those delivered already are found by their
Message-ID. Do not roll back to a version with another plan while an import
runs: it would read the position under its own plan and skip messages.

### Flag and Label Mapping

| Folder Type  | IMAP Label | IMAP Flags  | `is_import_sender` |
|-------------|------------|-------------|-------------------|
| Inbox       | *(none)*   |             | `False`           |
| Sent Items  | `Sent`     |             | `True`            |
| Drafts      | *(none)*   | `\Draft`    | `False`           |
| Deleted     | `Trash`    |             | `False`           |
| Outbox      | `OUTBOX`   |             | `True`            |
| Normal      | folder path|             | `False`           |

**Subfolders of special folders** inherit the parent's special type (so they
keep `is_import_sender`, IMAP flags, etc.) and get their own subfolder name as
an additional label. For example, a "Sent Items/Archives 2024" subfolder yields
`is_import_sender=True` + labels `Sent` and `Archives 2024`. Deeper nesting
builds hierarchical paths: "Sent Items/Projects/Work" yields labels `Sent` and
`Projects/Work`.

Per-message flags from MAPI properties:
- `MSGFLAG_READ` → `\Seen`
- `MSGFLAG_UNSENT` or Drafts folder → `\Draft`
- `FLAG_STATUS >= 2` (follow-up) → `\Flagged`

### Chronological Ordering

Messages are collected in a first pass (lightweight metadata only), sorted by
`delivery_time` (oldest first, `None` timestamps last), then reconstructed to
EML one at a time in the second pass. This ensures proper threading while
limiting memory usage.

### Failure handling

- **Unreadable archive.** A corrupt/truncated PST (bad signature, or a MAPI
  tree missing its root folder / message store) fails the whole run with a
  `PSTFileUnreadableError` whose message carries the **`PST_UNREADABLE`** marker
  — the importer modal matches that marker to show a "retrying won't help,
  re-generate the archive" message instead of the generic error. Checked
  up-front (`assert_pst_readable`) so a bad file fails fast, not deep in the
  walk.
- **Oversized attachment.** An attachment beyond the per-message size budget
  (`MAX_INCOMING_EMAIL_SIZE`) fails the **whole message** (raised as
  `OversizedAttachmentError`, counted in `failure_count`) rather than silently
  delivering a truncated copy that looks like a success.
- **Unreadable single message.** A message libpff can't read, or whose EML
  reconstruction raises, is counted as one failure (`eml_bytes=None`) and the
  walk continues — one bad message never aborts the import.
- **Unreadable parts of the archive.** A folder whose message list or
  subfolders libpff can't read, a message it can't read while building the
  plan, and an unreadable attachment or attachment list are skipped with a
  warning in the log. These are not counted as failures.
- **Items that are not messages.** An item libpff does not recognize as a
  message (it gives a bare `pypff.item`) is skipped with a warning.

## Key Files

| File | Description |
|------|-------------|
| `core/services/importer/pst.py` | PST parsing, folder detection, EML reconstruction; `run_pst` runner: flag/label logic, progress reporting, resume |
| `core/services/importer/tasks.py` | `run_import_task` orchestration: guards, run lock, watermark hand-off, terminal transition |
| `core/services/s3_seekable.py` | S3-backed seekable file reader with LRU cache |
| `core/tests/importer/test_pst_import.py` | Unit and integration tests |

## Dependencies

- **pypff** (libpff-python): Python bindings for reading PST files. The
  recipient table (`message.recipients`) needs 20260926 or later.

## Backlog

Known gaps, with counts from a test corpus of 36 public PST and OST files
(4661 items).

- **Re-importing does not repair.** A message already in the mailbox is
  skipped by Message-ID on a new import, so mail imported by an older version
  keeps its recipients and sender. Repairing it means re-importing into an
  empty mailbox, or matching on Message-ID and replacing what changed.
- **Embedded messages.** A forwarded message attached as an item
  (`PR_ATTACH_METHOD` 5) has no pypff binding (`libpff_attachment_get_item`).
  `read_buffer` returns libpff's internal node bytes, imported as a junk
  `application/octet-stream` attachment (84 in the corpus). Skip them, or
  rebuild them as `message/rfc822` once pypff exposes them.
- **RTF bodies.** RTF-only messages (408 in the corpus, almost all in OSTs)
  import with an empty body and a `message.rtf` attachment. Most are
  `\fromtext` and some `\fromhtml` encapsulations (MS-OXRTFEX), which can be
  turned back into a text or HTML body.
- **Items that are not mail.** Folders without a container class can hold
  appointments, contacts, tasks and notes, imported as mail. Skipping message
  classes known not to be mail (`IPM.Appointment`, `IPM.Contact`,
  `IPM.DistList`, `IPM.Task`, `IPM.StickyNote`, `IPM.Activity`) would not miss
  mail; keeping only known mail classes would, as mail comes in many classes
  (`IPM.Note.*`, `IPM.Schedule.Meeting.*`, `REPORT.*`, `IPM.Post`, custom
  ones).
- **OST layout.** In an OST the IPM subtree sits under "Root - Mailbox", not
  under the root folder, and `_find_ipm_subtree` only looks at the root's
  children: special folders are then not detected.
- **Folder names in ANSI PSTs** are read in the file's codepage: a folder has
  no `PR_MESSAGE_CODEPAGE`.
- **Categories.** Outlook categories (`Keywords`, a multi-value named
  property) could become labels.
- **Untrusted C parser.** libpff parses the uploaded file in the worker
  process. CVE-2026-116735 (fixed in 20261030) and CVE-2026-110598 (affects
  through 20260926) are filed against the libpff repository, not the PyPI
  package, so `pip-audit` does not report them: track libpff releases by
  hand, and consider parsing in a subprocess with memory and time limits.
- **Build tools.** `build-essential` in `src/backend/Dockerfile` may only be
  there to build libpff-python from source; 20261030 has manylinux wheels for
  x86_64 and aarch64. Check that no other dependency builds from source before
  dropping it.
