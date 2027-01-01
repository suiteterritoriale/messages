# jmap-email

A strict-JMAP RFC 8621 Email object library for Python 3.14+, with
MIME parsing that shows only what other parsers read alike, strict
address parsing and strict-by-design composition.
**One runtime dependency**: the package is built on the Python stdlib
`email` package, plus null-safe shape accessors over the JMAP Email
object. A multipart body is split and its parts decoded only where
every reader does it alike, so as not to add a reading of its own (see
[The MIME tree](#the-mime-tree)). The single dependency is
[`idna`](https://pypi.org/project/idna/), for UTS 46 non-transitional
domain encoding: the stdlib codec is IDNA2003, which silently folds
`faß.de` into the *distinct* registrable domain `fass.de`.

The codebase came out of operating an inbound mail pipeline; every CVE
and research result in the [defense matrix](#defense-matrix) below has
a regression test under `tests/`.

> Status: **beta** while the public API stabilizes. The wire shape
> conforms to RFC 8621 §4. Per SemVer, 0.x releases may still make
> breaking API changes — 0.2.0 renamed `ParseLimits` → `ParseOptions`
> and moved the `TypedDict` shapes to `jmap_email.types`; every breaking
> change is called out in the [CHANGELOG](CHANGELOG.md).

## Why a Python 3.14.10 floor?

The library still relies on the stdlib `email` package to hold header
fields, parse dates, read parameters for some defect checks and write
composed messages (decoding the encoded words of their display names),
so its fixes
change our output. 3.14.10 is the release CI tests on. Earlier ones lack:

- [CVE-2026-1299](https://osv.dev/vulnerability/CVE-2026-1299), fixed in
  3.14.3: `BytesGenerator`, which the composer writes with, let a newline
  in a header value inject a header;
- the 3.14.7 change that makes `parsedate_to_datetime` raise
  `ValueError`, not `OverflowError`, for a year or zone out of range,
  which `parse_date` relies on.

## Quick start

```bash
pip install jmap-email
```

```python
import jmap_email

# Parse raw RFC 5322 bytes → JMAP Email object dict (RFC 8621 §4),
# or None when the input is fundamentally unparseable (empty, non-bytes,
# stdlib produced no Message, etc.). parse_email never raises — the
# failure mode is a single `is None` check at the call site.
email = jmap_email.parse_email(raw_bytes)
if email is None:
    ...  # log + skip / 400 / quarantine — caller's choice

# Recoverable damage (a salvageable malformed header, a body that does
# not decode alike everywhere and is not shown, …) surfaces in
# email["_ext"]["defects"] when you opt into the project-extension
# namespace:
email_with_ext = jmap_email.parse_email(raw_bytes, extensions=True)
defects = (email_with_ext or {}).get("_ext", {}).get("defects") or []
email["subject"]        # str | None  (NFC normalised)
email["from"]           # [{"name": str | None, "email": str}, ...] | None
email["sentAt"]         # ISO-8601 with offset, e.g. "2026-06-08T14:30:00+02:00"
email["textBody"]       # JMAP EmailBodyPart[]
email["bodyValues"]     # {partId: {"value", "isEncodingProblem", "isTruncated"}}
email["headers"]        # [{"name": "<wire-case>", "value": "<raw>"}, ...]
email["hasAttachment"]  # bool
email["preview"]        # str  (≤256 chars, plain-text)

# Strict-by-design composer accepts the same JMAP shape on input.
# sentAt is required (RFC 5322 §3.6.1) — pass it explicitly.
raw = jmap_email.compose_email({
    "from": [{"name": "Alice", "email": "alice@example.com"}],
    "to": [{"name": "Bob", "email": "bob@example.com"}],
    "subject": "hi",
    "sentAt": "2026-06-08T12:00:00+00:00",
    "textBody": [{"partId": "1", "type": "text/plain", "content": "hello"}],
})
# raw is RFC 5322 bytes ready for SMTP delivery (e.g.
# smtplib.SMTP.sendmail handles dot-stuffing for you).
```

## Third-party parsers

A message is read by several programs on its way: the servers that
receive it, the programs that check or index it, then a mail client. They
agree on well-formed mail. On damaged mail each has its own way, and what
one of them checked is then not what another shows. So this library avoids
a reading of its own: it shows what other parsers read alike, and flags or
withholds the rest.

To find where they differ, it is compared with three parsers written
independently of each other, the *reference parsers*:

- Python's `email`, the stdlib one. The test suite compares address lists
  and composed messages with it. It also holds the header fields here, but
  splits and decodes no MIME part;
- [rspamd](https://github.com/rspamd/rspamd) 4.3.4, in C
  (`tools/rspamd-diff`);
- [mail-parser](https://github.com/stalwartlabs/mail-parser) 1.0.6, in Rust
  (`tools/mailparser-diff`).

None is the truth when they differ: RFC 5322 and the MIME RFCs are. They
narrow down the edge cases, and the limits past which they stop reading
explain some of ours. dkimpy, Postfix and common mail clients were looked
at too. This document and the code name a parser where the behaviour is
its own; "readers" are all of these.

## Conformance

`parse_email()` produces a JMAP Email object per RFC 8621 §4 with the
following defaults, matching `Email/get` `defaultProperties`:

| Property            | Default emitted? | Notes                                  |
| ------------------- | ---------------- | -------------------------------------- |
| Email metadata (`id`, `blobId`, `threadId`, `mailboxIds`, `keywords`, `size`, `receivedAt`) | No | Server-set; out of parser scope |
| `subject`           | Yes              | NFC-normalised; `null` when absent     |
| `from` / `sender` / `to` / `cc` / `bcc` / `replyTo` | Yes | `EmailAddress[]`, empty when the field holds no address; `null` when absent |
| `messageId` / `inReplyTo` / `references` | Yes | `String[]` (no `<>`) or `null` |
| `sentAt`            | Yes              | ISO-8601 with offset; `null` when absent |
| `headers`           | Yes              | `[{name, value}]` ordered; `value` is RFC 8621 Raw form (byte-faithful, NOT encoded-word-decoded) |
| `textBody` / `htmlBody` / `attachments` | Yes | `EmailBodyPart[]` per RFC 8621 §4.1.4 |
| `hasAttachment`     | Yes              |                                        |
| `preview`           | Yes              | ≤256-char plain-text excerpt; HTML/MD-stripped + whitespace-normalised |
| `bodyValues`        | Yes              | `{partId: EmailBodyValue}` per §4.1.5; text-body parts then carry metadata only |
| `bodyStructure`     | Opt-in           | `parse_email(raw, body_structure=True)` |
| `_ext`               | Opt-in           | `parse_email(raw, extensions=True)` — project extensions; see below |

Parser-only fields (`preview`, `bodyValues`, `bodyStructure`,
`hasAttachment`, `ext`) are ignored on composer input — passing them
through `compose_email` is harmless.

### Project extensions (`ext`)

`extensions=True` adds a single `_ext` sub-dict to the output.
These fields are NOT in RFC 8621 — they expose information the parser
already computes so consumers don't have to re-walk the message:

- `_ext.defects`: the damage found in the message and its parts, under
  the stdlib's names where one exists (`CloseBoundaryNotFoundDefect`, …),
  plus the parser-ambiguity markers below; useful for message-store quarantine
  policies (the Mailman pattern). Each part with `isEncodingProblem`
  has one here.
- `_ext.withheld`: parts are left out of `textBody`, `htmlBody` and
  `attachments`: a multipart shown without its parts, parts past the
  limits, or the whole body. A part listed but not shown has
  `isEncodingProblem` instead.
- `_ext.resent` — Resent-* typed projection (see below). Present only
  when the wire carries at least one Resent-* header.

Every `EmailBodyPart` (in `textBody`, `htmlBody`, `attachments`, and
`bodyStructure`, a multipart included) with defects of its own also
carries `_ext: {"defects": [...]}`, so that a reader can tell which
part to hide or warn about. It is present without `extensions=True`.
A text part's charset defect is on its `textBody` or `htmlBody` entry
only: it comes from reading its text.

#### Parser-ambiguity markers

Some MIME constructs are resolved differently by each program that reads a
message (see [Third-party parsers](#third-party-parsers)), and that gap is
exploitable: a program that checks the message can be made to read past
content the client goes on to render. Differential fuzzing of servers,
filters and mail clients demonstrates working smuggling on exactly these
constructs.[^mime2025]

Where readers may differ, this parser shows less (see
[The MIME tree](#the-mime-tree)) and carries on. What it will not do is
hand you a parse without telling you, so each construct also lands in
`_ext.defects`:

| Marker | Construct | Why it matters |
| --- | --- | --- |
| `DuplicateFromDefect` | more than one `From` | one identity for the program that authenticated the message, another for the human who reads it (CERT VU#517845) |
| `MalformedFromAddressDefect` | a `From` domain not in its current RFC 5322 form: white space or a comment between its dots (`bank .test`), a source route, a byte that is no UTF-8, or a non-ASCII domain IDNA maps to another (`bank.test` with a zero-width space before the dot) or that is not NFC (a Kelvin sign for its `k`), or one rspamd reads otherwise (`bank.test;` in `<x;ceo@bank.test;`) | rspamd checks DMARC on a domain that cannot fail (`bank .test`) while the reader is shown `bank.test` |
| `MultipleFromAddressesDefect` | a `From` field with more than one address, counted as rspamd does, valid or not: one per `<…>`, and one per other text with an `@` (`ceo@bank.test, x@evil.test`, `ceo@bank.test, <>`, `John <j@x.test> <k@y.test>`), some in quotes when quotes hold a `<` (`ceo@bank.test, "x <x@evil.test>`) | rspamd checks no DMARC on it (RFC 9989 §11.5) while the reader is shown `ceo@bank.test` among the senders |
| `DuplicateScalarHeaderDefect` | any other RFC 5322 §3.6 max=1 header twice, but To, Cc and Bcc (read as one list) and Reply-To (see the next row) | `Subject`, `Date`, `Message-ID`, …: first wins here, last may win elsewhere |
| `ConflictingReplyToDefect` | `Reply-To` fields that differ (ezmlm writes the list's, then the author's) | rspamd reads the first, other readers may take another: `replyTo` is `[]`, so a reply goes to the sender. Fields that agree are shown |
| `DuplicateContentTypeDefect` | more than one `Content-Type` | readers take the first or the last; we read them only when they are the same |
| `ConflictingContentTypeDefect` | with it, when the `Content-Type` values differ (the case of the type and the charset, the order of different parameters and quoting aside) | two readers, two trees: the part is an attachment of unknown type |
| `MalformedContentTypeDefect` | a `Content-Type` not written as RFC 2045 writes it: a comment, a type without subtype, parameters without `;`, a control or a byte that is not UTF-8; or a multipart with a form feed, a fold next to the `/` or before a `=`, an RFC 2231 parameter without a name or a value, or more than 100 parameters | each reader makes something else of it (rspamd reads `text` as `text/plain`, mail-parser finds no boundary in these multiparts): the part is an attachment of unknown type, empty when the value mentions a multipart, which rspamd may split |
| `DuplicateTransferEncodingDefect` | more than one `Content-Transfer-Encoding` | two readers can disagree on whether the body is encoded at all |
| `ConflictingTransferEncodingDefect` | with it, when the values differ (case and white space aside) | one reader decodes the body, the other shows it as it is: we do not show it |
| `UnrecognizedTransferEncodingDefect` | a value that is not a name of RFC 2045 §6.1 (`bas64`, `base64;`, `base64 (c)`, `x-uuencode`, …) | readers guess: rspamd decodes `base64;`, `base64; x=y` and uuencode, others show the data as it is. We do not show the body |
| `DuplicateBoundaryParameterDefect` | two `boundary=` parameters | readers take the first or the last |
| `ConflictingBoundaryParameterDefect` | with it, when the boundaries differ | each delimits parts the other reader never sees: the multipart is not split |
| `MissingMimeVersionDefect` | MIME syntax with no `MIME-Version` | a strict receiver reads the body as flat text and never sees the parts |
| `NonEmptyPreambleDefect` | text before the first boundary | RFC 2046 §5.1 says ignore it, and we do — Thunderbird and Evolution show it as the first line |
| `NonEmptyEpilogueDefect` | text after the closing boundary | the same gap at the other end of the body |
| `ConflictingAttachmentNameDefect` | part names itself twice, differently | `Content-Type: name=` vs `Content-Disposition: filename=` vs `filename*` — the recipient saves it under a name you never saw |
| `ConflictingAttachmentExtensionDefect` | a part's names, decoded, end in different extensions | the one checked may be `.pdf` and the one saved `.exe`. The part is named from the field rspamd and RFC 2183 name it from: the `filename`, the Content-Type `name` only without one; unnamed when `filename` and `filename*` differ in extension. When they differ in the rest only, the name is the `filename*` one (RFC 6266 §4.3), which may not be the one rspamd took: the extension is always the one it checked |
| `PartNamedAsMessageDefect` | a part named `*.eml` that is not `message/rfc822` | rspamd parses it as a message, so an HTML part is read as text without its links: the part is an attachment |
| `PlainTextReadAsHtmlDefect` | a `text/plain` part named `*.htm(l)`, or whose first 4096 bytes weigh 40 or more by rspamd's HTML patterns (`<html` 32, `<!DOCTYPE html` 33, `<body`, `<table`, `<script` 20, `<a `, `<p`, `<div`, `<span` 10, each occurrence counted) | rspamd parses it as HTML and does not read the text of its comments and attributes: the part is an attachment |
| `TextNamedAsFileDefect` | a `text/plain` or `text/html` part named with another extension than `txt`, `htm` or `html`, or with a name not read here | rspamd reads no text in a part named as the format it starts with (`a.pdf` holding `%PDF-`), nor in one named `*.zip` where it finds an archive, and may read a name we do not (`filename*=x-bogus''a.html`): the part is an attachment |
| `BinaryTextDefect` | a `text/plain` or `text/html` part holding a control byte (tab, line breaks, ESC, SO and SI aside) | rspamd reads no text in binary data, nor in a part where it finds an archive (starting with `PK\x03\x04`, or with `MZ` and ending with a zip), and every archive holds one: the part is an attachment |
| `ControlCharInHeaderDefect` | NUL or control character in a MIME header | read three ways: stripped, truncated at it, or kept: one part, three filenames. No type or name is read from a value with a control other than NUL. A NUL is dropped, as rspamd drops it (`a.exe\0.pdf` is `a.exe.pdf`), and the value read; in a part's header section it makes the part's headers malformed instead (`MalformedPartHeaderDefect`) |
| `NulInHeaderDefect` | NUL in a MIME header, or in what a reader may take for a part's header section | C readers end the value or the line there; `Content-Transfer-Encoding\0: base64` is a field to a reader that drops the NUL |
| `MalformedPartHeaderDefect` | a part's header section readers may read otherwise: a line that is no field, a lone CR, a NUL, or a part with no empty line; or one with more than `max_header_fields` fields | some readers end the section there or take it for text (rspamd), others take a part with no empty line for all header (mail-parser): the part is an empty attachment of unknown type |
| `NoBoundaryInMultipartDefect` | multipart with an absent or empty `boundary=` | rspamd splits at the first `--` line, other readers not at all: the multipart is not split |
| `Rfc2231BoundaryDefect` | a `boundary*` parameter: a `boundary` in RFC 2231 form (`boundary*=`, `boundary*0`, `boundary*1`...) | readers apply its charset (`boundary*=iso-8859-1''%E9` is `é` to rspamd) and join its pieces differently; no mailer writes a boundary of ASCII characters this way. The multipart is not split |
| `InvalidBoundaryDefect` | a `boundary` ending in a space, or holding a quote, a backslash, a `;` or a non-ASCII character | readers drop the final space or keep it, end the value at the `;`: the multipart is not split. A boundary with a control character or a byte that is not UTF-8 is a `MalformedContentTypeDefect` instead |
| `AmbiguousDelimiterDefect` | a line a lenient reader takes for a delimiter and we do not: of the boundary in another case, after the closing delimiter, after a lone CR, past 100 000 `--` lines, one holding the delimiter inside it where no delimiter line follows (mail-parser ends the part there), or one that only begins with the boundary (`--boundaryX`, or a delimiter of a nested boundary that begins with it: RFC 2046 §5.1.1 compares the beginning of a line); or a boundary that begins, or begins with, one of an enclosing multipart (`a--` in `a`: the delimiter `--a--` closes `a`). A boundary ending in `--` alone, as Foxmail writes them, is read alike | rspamd splits at most of them and may read the parts whole too, readers following RFC 2046 to the letter split at the last, the stdlib at none: no part of the message is shown |
| `BoundaryReuseAmbiguousStructure` | a nested multipart declares the boundary of a multipart around it (RFC 2046 §5.1.1), even in a header section or `Content-Type` not read here, whose boundary is, begins or begins with it; or a carried message (`message/*`), or a part of a digest whose header section or `Content-Type` is not read here (a message to mail-parser), holds a `Content-Type` with such a boundary, or one it cannot be compared with (RFC 2231 form, encoded word, comment before it) | readers give its delimiter lines to one or the other: no part of the message is shown |
| `MimeNestingLimitDefect` | a multipart deeper than `max_mime_nesting_depth` | kept without parts, as rspamd keeps one past its depth |
| `MimePartLimitDefect` | more parts than `max_mime_parts`, or 10 000 as rspamd counts them, the parts of carried messages (`message/*`, `*.eml`) included; a carried message whose encoding is damaged, more decoded carried messages than twice the message's size, or carried messages past `max_mime_header_bytes` or the header limits of mail-parser (next row), counts as that. Where rspamd may split otherwise (a carried message with an ambiguous delimiter, a multipart not split, a part maybe named `*.eml`), the most parts it may read are counted | past `max_mime_parts` the next parts are left out, though rspamd may have read them; past 10 000 it reads none of the next ones, which may be shown |
| `MimeHeaderLimitDefect` | a part past `max_mime_header_bytes`, or past what mail-parser keeps: 2^16 (65 536) fields and just under 2^18 (262 144) values (addresses, ids, keywords, parameters) in the message and those it carries, or 1 MiB in one header section with a `Content-*` field | it and the parts after it are not read (`MalformedPartHeaderDefect` too): mail-parser does not decode them. The message is refused when its own fields are past it |
| `InvalidMultipartContentTransferEncodingDefect` | a multipart whose `Content-Transfer-Encoding` is not 7bit, 8bit or binary (RFC 2045 §6.4) | with base64, rspamd decodes its parts that have none as base64 when they look like base64, other readers show them as they are. We do not show those parts, which carry the defect too (`UnrecognizedTransferEncodingDefect` for a multipart's encoding not read) |
| `EncodedMessageDefect` | a `message/rfc822` part encoded in base64 or quoted-printable (RFC 2046 §5.2.1) | written by old Django, PMMail, Courier. Readers decode it alike: reported only |
| `UnknownCharsetDefect` | a text part shown whose charset is not in `jmap_email.charsets` or does not read | ICU, which rspamd decodes with, may read it otherwise: no text |
| `FallbackCharsetDefect` | a text part shown, with no charset or one read as UTF-8, that is not UTF-8 | read in `fallback_charset`, where a stock rspamd guesses a charset; no text without one |
| `InvalidIso2022JpDefect` | ISO-2022-JP text with a non-ASCII byte, an escape RFC 1468 does not define, two escapes in a row, SO or SI, or a line break, a space or half a character in kanji | ICU decodes those otherwise: no text |
| `InvalidQuotedPrintableDefect` | a `=` not before two hex digits or a line break, or a CR not before a LF (RFC 2045 §6.7) | decoders differ: `inv=\rJUNK\noice` is `invoice` for the stdlib, `invJUNK\noice` for rspamd, and the raw form breaks words and links where rspamd does not; `you\rfor` is `youfor` for mail-parser. We do not show the body |
| `InvalidBase64Defect` | base64 whose data before its first `=`, what is not of its alphabet removed, ends in a group of one character, or of two or three with no `=` after (RFC 2045 §6.8) | decoders read the bits left otherwise: rspamd decodes a last group of two or three (`SGVsbG8` is `Hello`) and drops a lone character. We do not show the body |
| `Base64DataAfterPaddingDefect` | base64 data after a `=`: ezmlm appends its list footer so, encoded apart | decoders read what follows each their own way: Perl's MIME::Base64 stops, Python since gh-145264 runs the bits on, a stock rspamd 4.3.4 and mail-parser read on (`go https://evil.com` then `x.example/` is `evil.comx.example` to rspamd). Shown up to the first `=`; the rest, the footer, is not |
| `EncodedWordInParameterDefect` | RFC 2047 `=?…?=` in a MIME parameter | not permitted there (RFC 2231 is the mechanism); we decode a name made of words only, others show it raw |
| `EncodedWordInBoundaryDefect` | `=?` in a multipart's `boundary` | rspamd decodes it, other readers do not: the multipart is not split |
| `FoldInQuotedParameterDefect` | a header folds *inside* a quoted parameter value | `filename="pay<CRLF> load.exe"` — we unfold to `pay load.exe`, a parser dropping the whole fold reads `payload.exe`, one truncating at CR reads `pay` |
| `PartialMessageDefect` | `message/partial` | RFC 2046 §5.2.2 splits one message across several; the payload exists only after a reassembly that a program reading one message never does |
| `ExternalBodyDefect` | `message/external-body` | the content is fetched from elsewhere, so it is not in this message for anyone to check |
| `AddressListTruncatedDefect` | address header past `max_address_list_bytes` | entries past the cut are dropped, so the list we report is shorter than the wire's — and empty (`[]`) when no mailbox separator precedes the cap. A recipient you never see is one you cannot act on |
| `InvalidAddressDefect` | an entry of an address field that gives no mailbox (see [Parsing addresses](#parsing-addresses)) | the list we report is shorter than the wire's, and another reader may take an address from that entry |

None is an error. Mail from common clients raises few of them, but RFC
2046 allows a preamble, and many clients write one ("This is a multi-part
message in MIME format."). Treat them as input to a policy: score them,
quarantine on them, or log them and move on.

Readers take the top-level header section otherwise in three cases. A
line that is not a field (`MissingHeaderBodySeparatorDefect`) is skipped
with the folded lines under it, as rspamd skips it, and the fields after
it are read; before any field, in a message with no empty line, it
starts the body, as rspamd reads it. The stdlib and Postfix start the
body there, and dkimpy refuses the message. A lone CR
(`LoneCarriageReturnInHeaderDefect`) is a space, as for DKIM verifiers;
rspamd ends the line there. A folded first line
(`FirstHeaderLineIsContinuationDefect`) is skipped, as by the stdlib;
rspamd reads it as a field. RFC 5322 allows neither the first nor the
last. A lone CR is obsolete syntax in an unstructured field (RFC 5322
§4.1), but no SMTP client may send one (RFC 5321 §2.3.8). A receiver
should refuse all three. White space before a field's colon
(`Subject : x`) is read, as RFC 5322 §4.5 asks of receivers, and gives
`WhiteSpaceBeforeColonDefect`: dkimpy refuses such a field, and skips
`From : x` as an mbox line, so a signer should refuse it.

The stdlib neither splits nor decodes the body, so its own defects
(`InvalidBase64PaddingDefect`, `MultipartInvariantViolationDefect`, …) are
not reported: damaged encodings give `InvalidBase64Defect` and
`InvalidQuotedPrintableDefect`. The damage this parser finds keeps the
stdlib name where one exists: `NoBoundaryInMultipartDefect` (for an empty
boundary too), `InvalidMultipartContentTransferEncodingDefect`,
`StartBoundaryNotFoundDefect`, `CloseBoundaryNotFoundDefect`,
`MisplacedEnvelopeHeaderDefect` (an mbox `From ` line after the first
field), `MissingHeaderBodySeparatorDefect` (a line that is not a field, or
a folded line under an mbox line) and
`FirstHeaderLineIsContinuationDefect`. `BodyStructureWalkError` marks an
unexpected error while sorting the parts: the body lists are then
incomplete.

Header values are read under `compat32`, which checks none of them, so the
defects the stdlib finds in a value under its default policy are not
reported either: `InvalidDateDefect`, `ObsoleteHeaderDefect`,
`InvalidHeaderDefect` (junk in Content-Type, Content-Disposition,
MIME-Version or Message-ID), `NonASCIILocalPartDefect`,
`UndecodableBytesDefect`. None changes how the message is split or shown.
They could be added later, for scoring.

One related scope boundary, which is *not* a marker because it would
fire on every forwarded message: attachments nested inside a
`message/rfc822` part are not enumerated in the outer `attachments`
list. The nested message arrives whole, as one attachment carrying its
raw bytes in `content` — re-run `parse_email` on those bytes if you
check attachments, or a payload one level down stays invisible to you.

[draft-chen-email-mime-ambiguity-defense][ietf-mime] names these anomaly
classes: `dup-content-type` (`DuplicateContentTypeDefect`),
`nul-in-header` (`NulInHeaderDefect`, `ControlCharInHeaderDefect` for the
other control characters), `empty-boundary`
(`NoBoundaryInMultipartDefect`), `invalid-b64-char` (`InvalidBase64Defect`),
`qp-broken-softbreak` (`InvalidQuotedPrintableDefect`) and
`encoded-word-in-parameter` (`EncodedWordInParameterDefect`). It asks that
an empty boundary, a NUL in a MIME header and conflicting MIME headers be
refused or quarantined by default.

[^mime2025]: S. B. Andarzian, M. Meyers, E. Poll, *Email Smuggling with
Differential Fuzzing of MIME Parsers*, Radboud University, 2025. See also
J. Chen et al., *Inbox Invasion: Exploiting MIME Ambiguities to Evade
Email Attachment Detectors*, CCS '24.

[ietf-mime]: https://datatracker.ietf.org/doc/draft-chen-email-mime-ambiguity-defense/

### The MIME tree

Every program on a message's way splits and decodes damaged MIME its own
way. Each way of reading is one more place for a payload to hide, in a
part one program checks and another shows differently. So this parser
reads MIME only as RFC 2045, 2046 and 2047 write it, which every reader
reads alike, the [reference parsers](#third-party-parsers) included.

Reading something else is a judgement made case by case, and only when
all of these hold:

1. legitimate mail needs it: software that writes it (ezmlm, Outlook,
   Foxmail...), and what refusing or withholding it costs the user. Our
   corpora are evidence, not proof;
2. no reader we know of (the reference parsers, common filters and mail
   clients) reads less than what is then shown.
   Copying a leniency of one parser alone is not enough: its next version,
   or another one, may read less;
3. rspamd and mail-parser read it the same way.

When a need fails the second, the smallest reading that meets it is
looked for: repeated `Reply-To` fields are shown only when they agree.

Where readers may differ, it shows less:

- a part whose `Content-Type` is not a type, a subtype and `;`
  parameters, or has several that differ, is an attachment of unknown
  type (`application/octet-stream`), empty when it mentions a multipart;
  so is a part whose header section has a line that is no field, a lone
  CR or a NUL, or a part with no empty line, and it is empty;
- a multipart is split only at the lines that are `--`, its boundary,
  `--` when closing, and white space. One whose boundary is absent, in
  RFC 2231 or RFC 2047 form, or holds what readers read otherwise (a
  final space, a control, a quote, a backslash or a `;`) is not split; a
  line a lenient reader takes for a delimiter and we do not (rspamd
  compares them without case, and splits after the closing one) leaves
  no part of the message shown;
- a body is decoded only under a transfer encoding named as RFC 2045 §6.1
  names it on the part itself, and only when decoders read it alike:
  base64 up to its first `=`, ending there in whole groups (see
  `Base64DataAfterPaddingDefect`); quoted-printable whose
  every `=` is before two hex digits or a line break, with no CR but
  before a LF. rspamd decodes the
  other bodies anyway, and a part without an encoding that looks like
  base64 in a multipart encoded in base64: those are not shown (no text,
  or an empty attachment), and the part has `isEncodingProblem: true`;
- text is read only in a charset of `jmap_email.charsets`, where Python
  reads each ASCII character as ICU, which rspamd reads with, does.
  Text in another charset is not shown. Text that is not UTF-8, with no
  charset or one read as UTF-8 (`us-ascii`, `unknown-8bit`... in
  `charsets.CHARSETS`), is read in `fallback_charset` (windows-1252 by
  default), or not shown when it is None, as a stock rspamd guesses its
  charset. `isEncodingProblem` is set
  in each case (see [Parse options](#parse-options));
- encoded words (`jmap_email.encoded_words`) are decoded in those
  charsets. A space written as is in Q text, which RFC 2047 §4.2 forbids
  but some senders write, is read as a space, as by the reference
  parsers; a tab or another control there leaves the
  word as written, as rspamd leaves it. If a `=?` outside the words starts
  something else, the value is kept as written without its words, which
  rspamd 4.3.4 may lose
  (`a =?utf-8?Q?secret?= =?utf-8?Q??= c` is `a =?utf-8?Q??= c` to it). In
  a header value, control characters other than
  white space become `?`, as rspamd shows the C0 ones and DEL.
  Attachment names: see [Attachment filenames](#attachment-filenames).

The defects of a multipart not split (`NoBoundaryInMultipartDefect`,
`Rfc2231BoundaryDefect`, `EncodedWordInBoundaryDefect`,
`InvalidBoundaryDefect`, `ConflictingBoundaryParameterDefect`,
`StartBoundaryNotFoundDefect`, which rspamd splits at a line of its
boundary found further in the message), or of a message shown without
its parts (`AmbiguousDelimiterDefect`,
`BoundaryReuseAmbiguousStructure`), are worth refusing the message for,
so its sender learns it was not read. For the last two, with
`body_structure=True`, `bodyStructure` lists no part either.

By default, a multipart deeper than 31 levels is kept without parts, as
rspamd keeps it (`MimeNestingLimitDefect`); past
`max_mime_parts` (1000 by default) the next parts are left out
(`MimePartLimitDefect`), where rspamd reads up to 10 000, the parts
of carried messages included: reaching that is `MimePartLimitDefect` too.
Raising either past its limits shows parts it did not read (see
[Parse options](#parse-options)).

Past `max_mime_header_bytes`, or the header fields mail-parser keeps, a
part and those after it are not read
(`MimeHeaderLimitDefect`).

Of the crafted messages of 10 MB we measured, none took more than about
2.5 s (999 parts of 998 header fields each; 900 KB of parameters in one
`Content-Type` take about 1.7 s, lines of `--` alone about 1.1 s, delimiters
and encoded bodies under 0.3 s). One message combining them adds these up.

### `EmailBodyPart` extensions

RFC 8621 §4.1.4 lists the `EmailBodyPart` shape as `partId`, `blobId`,
`size`, `headers`, `name`, `type`, `charset`, `disposition`, `cid`,
`language`, `location`, `subParts`. The library extends that shape
with project fields: `isEncodingProblem` and `_ext` (see
[Project extensions](#project-extensions-ext)), and these two. Where each
shows up:

| Location               | `content`                | `sha256` |
|------------------------|--------------------------|----------|
| `attachments[i]`       | always (`bytes`)         | always   |
| `textBody[i]` / `htmlBody[i]` with `body_values=False` | yes (`str` for text/*, base64 `str` for inline media) | no |
| `textBody[i]` / `htmlBody[i]` with `body_values=True`  | absent — content moves to `bodyValues` per §4.1.4 | no |
| `bodyStructure` and its `subParts` tree                | never                    | never    |

- `content` exists because the library has no blob store to satisfy
  the spec's `blobId` → fetch-by-blob contract. Callers need the
  bytes somewhere on the part. Attachment `content` is never
  stripped; text/html `content` follows the `body_values` flag.
- `sha256` is the hex digest of the part's decoded bytes — useful
  for dedup / blob storage. Attachment parts only.

In `bodyStructure`, only `_ext` is added to the RFC 8621 shape. Strict
consumers should ignore unknown keys. Composer input that
includes these fields is harmless — the composer ignores parser-only
metadata.

### Duplicate scalar headers

RFC 5322 §3.6 marks From / Sender / Reply-To / To / Cc / Bcc /
Message-ID / In-Reply-To / References / Subject / Date as `max=1` —
each may appear at most once. Real-world senders sometimes emit
duplicates anyway. The parser follows the stdlib
`email.message.Message[name]` convention: when a header is repeated,
the first occurrence wins for the scalar JMAP projection, but To, Cc and
Bcc are read as one list, and `Reply-To` is shown only when its copies
agree (`ConflictingReplyToDefect`). Every occurrence still appears in
the `headers` list in document order.
Background: see "Detection of Weak Links in Authentication Chains",
USENIX Security 2020.

### Resent-* projection (`_ext.resent`)

RFC 8621 §4.1.3 names only the 11 base header convenience properties;
Resent-* is not on that list. The library pre-computes it as a §4.1.2
typed-projection idiom and exposes it under `_ext.resent` so forwarded /
resent mail handling doesn't need to walk `parsed["headers"]`. Sub-
fields mirror the base properties — `ext.resent["from"]`,
`["sender"]`, `["replyTo"]`, `["to"]`, `["cc"]`, `["bcc"]`,
`["messageId"]`, `["date"]` — and the sub-dict is omitted entirely
when no Resent-* header is present on the wire.

### Pragmatic deviations from RFC 8621

Two places where the parser knowingly deviates from the spec text.
Both are conscious choices for downstream safety; flagging them so
the contract is explicit:

- **`headers[i].value` is not strictly "Raw" form.** RFC 8621 §4.1.2.1
  defines "Raw" as the octets after the colon up to the final CRLF, folds
  included, with NULs dropped and invalid UTF-8 as U+FFFD. We keep the
  folds, drop the NULs (PostgreSQL `TEXT` cannot store them either) and
  additionally:
  - Remove the white space after the colon, as the stdlib stores a field.
  - Refuse a field above `max_header_value_bytes` (default 102 400), To,
    Cc and Bcc aside (cut at `max_address_list_bytes`):
    `parse_email` returns `None` rather than truncating — there is no
    generally safe place to cut an arbitrary field (see the options
    table below). Bounding the input also sidesteps the stdlib
    `_header_value_parser`'s quadratic-time hot spots on adversarial
    inputs (gh-136063).
  The `EmailBodyPart.headers[i].value` field follows the same policy.

- **Inline media isn't added to `attachments` in the `multipart/alternative`
  nullified-branch case.** The spec algorithm in §4.1.4 has a clause
  `if ((!htmlBody || !textBody) && isInlineMediaType(part)) attachments.push(part)`.
  We don't honor it. Effect: in the narrow case where a `multipart/
  alternative` ancestor has nullified one body branch and the message
  contains inline `image/*` / `audio/*` / `video/*`, the inline media
  appears in the surviving body but not in `attachments`. Matches what
  Gmail / Apple Mail render; differs from a strict spec walker.

## Parse options

Per-call options are passed via a frozen `ParseOptions` instance; the
default applies when no value is supplied. Most are hard caps against
adversarial input, but the bundle also carries format policy the RFC
leaves to the server, such as the `preview` length.

| Attribute                    | Default | Source                                   |
| ---------------------------- | ------- | ---------------------------------------- |
| `max_mime_nesting_depth`     | 31      | rspamd's depth (see [The MIME tree](#the-mime-tree)), lower than any resource cap; above it, parts it did not read are shown |
| `max_mime_parts`             | 1000    | Go `multipartmaxparts`, lower than rspamd's 10000; it counts the parts of carried messages too, this parser does not |
| `max_header_value_bytes`     | 102 400 | Postfix `header_size_limit`              |
| `max_header_fields`          | 1000    | fields in one header section; real mail holds about 130. Past it the message is refused, a part's section is not read |
| `max_mime_header_bytes`      | 1 000 000 | octets of `Content-*` values in the message, its parts and the messages it carries: parsing them costs up to about 2 s and 200 MB per megabyte. Past it by its own fields, the message is refused; the parts past it are not read |
| `max_address_list_bytes`     | 100 000 | Dovecot CVE-2024-23184 analogue          |
| `max_preview_chars`          | 256     | RFC 8621 §4.1.4 `preview` ceiling        |
| `max_preview_scan_bytes`     | 131 072 | bound `preview` work on markup-only input |
| `fallback_charset`           | `windows-1252` | the charset to decode a text part with when it claims UTF-8 (or has no charset) but is not valid UTF-8. If rspamd reads the mail before, it must fall back to the same charset, which takes a patch (`src/mpa/rspamd/rspamd-fallback-charset.patch`). None for a stock rspamd, which guesses the charset: such text is not shown |

Most excess input is silently truncated and logged at WARNING level.

`max_header_value_bytes`, `max_header_fields` and `max_mime_header_bytes`
are the exceptions: a field above the first (To, Cc and Bcc aside), or a
message header section with more fields than the second or more octets of
`Content-*` values than the third, makes `parse_email` return `None`. So
does one past the header limits of mail-parser
(`MimeHeaderLimitDefect` above), which no option changes.
RFC 5322 §2.2.3 puts no limit on a header
field — "an unfolded header field has no length restriction and
therefore may be indeterminately long" — so this is local policy, set to
Postfix's `header_size_limit`. Postfix discards the excess; we refuse the
message, because there is no generally safe place to cut an arbitrary
field. A shortened `Received` still looks well-formed to trust-scope
logic, and cutting an address list mid-token *manufactures* an address
nobody sent. `max_address_list_bytes` truncation, which applies below that
ceiling and, for To, Cc and Bcc, above it (a message to thousands of
named recipients is no attack), therefore cuts back to a top-level
mailbox separator (the same shape as Postfix's
`header_address_token_limit`, which discards excess *tokens* rather than
bytes) and records
`AddressListTruncatedDefect`.

A single process can host multiple workloads with different options —
they travel with the call, never via shared module state:

```python
from jmap_email import ParseOptions, parse_email

bulk = ParseOptions(max_mime_parts=5000)
gateway = ParseOptions(max_mime_parts=500)

parse_email(big_archive_message, options=bulk)
parse_email(inbound_smtp_bytes,  options=gateway)
```

`ParseOptions` is frozen and hashable; instances can be reused freely
across threads and as cache keys. (Pre-0.2 this was `ParseLimits`, passed as
`limits=`; both were renamed outright — see the [CHANGELOG](CHANGELOG.md).)

`DEFAULT_PARSE_OPTIONS` is the instance used when you pass no `options=`.
Every field has a default, so you rarely need it to *build* options —
`ParseOptions(max_mime_parts=500)` already inherits the rest. It's there to
read the shipped values without constructing anything:

```python
from jmap_email import DEFAULT_PARSE_OPTIONS

budget = DEFAULT_PARSE_OPTIONS.max_preview_chars   # 256
```

## Compose options

`ComposeOptions` is the compose-side peer of `ParseOptions` — same frozen,
hashable, `dataclasses.replace`-able shape, passed the same way:

```python
from jmap_email import ComposeOptions, compose_email

raw = compose_email(jmap, options=ComposeOptions(idna_encode_domains=True))
```

Where `ParseOptions` is mostly resource caps against hostile input, these
are output-correctness choices — each names a place where "strict" is
deployment-dependent rather than universal.

| Field | Default | Effect |
| --- | --- | --- |
| `emit_bcc` | `False` | Emit the `Bcc:` header. The entire point of Bcc is that it must not be transmitted; set `True` only for archive reconstruction (PST import), where the list was already in the source. |
| `idna_encode_domains` | `False` | IDNA-encode a non-ASCII **domain** to its A-label form (`contact@exemplé.fr` → `contact@xn--exempl-gva.fr`). |
| `allow_8bit` | `False` | Emit non-ASCII bodies as raw 8-bit instead of base64/QP. Requires 8BITMIME (RFC 6152) on the hop. |
| `allow_smtputf8` | `False` | Emit UTF-8 headers (RFC 6532) and permit a non-ASCII **local part**. Requires SMTPUTF8 (RFC 6531) on the hop. Implies `allow_8bit`. |

The last two name ESMTP capabilities of the hop the bytes are headed
for. This library does not discover those, and does not assume them —
hence the conservative defaults, which produce pure-ASCII 7-bit output
that any MTA accepts. How you learn them is yours: a relay whose
configuration you own, an EHLO response you read *before* composing, or
two variants composed up front so the delivery loop can fall back.

`in_reply_to` and `prepend_headers` stay keyword arguments on
`compose_email`: they are per-*message* data that changes on every call,
where everything in `ComposeOptions` is a property of the call site.

### Non-ASCII addresses

`idna_encode_domains` governs the domain, and deliberately only the domain.
Punycode is a DNS algorithm (RFC 3492/5891) and a local part is not a DNS
label, so an IDN domain has an exact ASCII wire form — the same one the MX
lookup has to use — and a non-ASCII local part has none.

A non-ASCII **local part** therefore needs `allow_smtputf8`, not this
flag: with `allow_smtputf8=True` the whole addr-spec travels as UTF-8, and
without it the address raises `InvalidAddressError`. Carrying one requires
SMTPUTF8 (RFC 6531), which is negotiated per-hop against the receiver's
EHLO, is viral across every address in the transaction, and has **no
downgrade path** — RFC 6530 dropped the mechanism RFC 5504 had specified.
Support is also not transitive: a relay that accepts your transaction may
itself have to forward to a hop that doesn't. That is why the ASCII
fallback variant below still rejects such an address: there is no ASCII
form of it to fall back *to*.

Left at the default, a non-ASCII *domain* raises too, because the composer
does not rewrite an address you handed it unless you ask.

### Composing a fallback pair

Because SMTPUTF8 is per-hop and cannot be discovered ahead of time, the
usual pattern is to compose both forms and let the delivery loop choose:

```python
from jmap_email import ComposeOptions, ComposeError, compose_email

preferred = compose_email(jmap, options=ComposeOptions(allow_smtputf8=True))
try:
    fallback = compose_email(jmap, options=ComposeOptions(idna_encode_domains=True))
except ComposeError:
    fallback = None   # no ASCII form exists — see below

smtp.ehlo()
if smtp.has_extn("smtputf8"):
    smtp.sendmail(sender, rcpts, preferred, mail_options=["SMTPUTF8", "BODY=8BITMIME"])
elif fallback is not None:
    smtp.sendmail(sender, rcpts, fallback)
else:
    ...  # bounce: RFC 6530 provides no downgrade for a UTF-8 mailbox name
```

An ASCII fallback exists whenever only the *domain* is non-ASCII. When
the **local part** is non-ASCII there is none — RFC 6530 dropped the
downgrade mechanism RFC 5504 had specified — and `compose_email` raising
is how you find that out. Bouncing is the specified behaviour, not a
gap in this library.

Worth knowing what the standard library does here, since it is not this:
under `email.policy.default` it RFC 2047-encodes a non-ASCII domain,
emitting `contact@=?utf-8?q?exempl=C3=A9?=.fr`, which RFC 2047 §5 forbids
inside an addr-spec and no MTA routes. It never punycodes, at any layer —
`smtplib.send_message` buckets any non-ASCII address straight to SMTPUTF8
or raises `SMTPNotSupportedError`. Converting the domain is left to you.

## Compose and parse policies

The two entry points use **different stdlib `email.policy` instances
on purpose**:

| Direction | Policy | Why |
|---|---|---|
| **Compose** (`compose_email`) | `email.policy.SMTP` (cloned, CTE 7-bit) | Caller-controlled input → must produce strictly RFC-compliant output. Enforces address-list folding, RFC 2047 / 2231 encoding, CRLF, line-length limits. |
| **Parse** (`parse_email`)     | `email.policy.compat32`                 | Used only to hold the header fields this library has read, and read their parameters: `compat32` returns the raw strings. The MIME split and the Content-Transfer-Encoding decoding are this library's own (see [The MIME tree](#the-mime-tree)). Address fields are not read through it either: see [Parsing addresses](#parsing-addresses). |

### Parser failure mode

`parse_email` is total: it returns a `JmapEmail` dict on success or
`None` on fundamental failure (empty bytes, wrong type, a header over
the `ParseOptions` caps, or any unhandled internal error). Caps log at
WARNING level, internal errors at ERROR with their traceback. No
exception escapes.

The `TypedDict` shapes describing the return value (`JmapEmail`,
`EmailAddress`, `EmailBodyPart`, `EmailBodyValue`, `EmailHeader`,
`Attachment`, `JmapEmailExt`) are annotation-only and live in the
`jmap_email.types` submodule — `from jmap_email.types import JmapEmail`.

```python
parsed = parse_email(raw)
if parsed is None:
    logger.warning("dropped unparseable message")
    return
...  # use parsed
```

Recoverable damage (a salvageable malformed header, an unknown
charset, etc.) keeps the parse on track — those are surfaced in
`parsed["_ext"]["defects"]` when the caller opts in via
`parse_email(raw, extensions=True)`.

### Composer error hierarchy

`compose_email` raises a typed exception that subclasses `ComposeError`.
Callers that don't want to discriminate can catch `ComposeError` only;
callers that do can dispatch on the subclass:

```text
ComposeError
├── InvalidAddressError       # missing/malformed `from`, `to`, …
├── InvalidMessageIdError     # Message-ID / In-Reply-To / References / Content-ID
├── InvalidDateError          # `sentAt` missing or unparseable
├── AttachmentError           # missing content, bad base64, bad MIME type, …
└── HeaderInjectionError      # custom-header name not RFC 5322 ftext
```

The composer is strict on every input the caller controls. Silently
substituting `now()` for a missing `sentAt`, or quietly dropping a
broken attachment, would be invisible data loss for the sender.

- Want "now" for `sentAt`? Use the `now_sent_at()` helper:
  `compose_email({..., "sentAt": now_sent_at(), ...})`.
- Handling flaky attachment input? Wrap the compose call in
  `try / except ComposeError` (the base class catches every
  composer error subclass — `InvalidAddressError`,
  `AttachmentError`, etc. — at once).

## Shape helpers

Every JMAP field is a list — `from`, `to`, `messageId`, `headers`, …
Reading them safely usually means writing `parsed.get("from") or []`,
then indexing, then `.get`. Skip that with these helpers:

```python
from jmap_email import (
    single_from_address,
    first_address, first_address_email, first_address_name,
    first_msgid, msgid_chain, sent_at_to_datetime,
    find_header, find_headers, has_header,
    body_part_text, body_text_joined,
)
```

`first_address*` read the first entry of a list, which is fine for
display. For the author as an identity, use `single_from_address` (see
[Who sent it](#who-sent-it-single_from_address)).

About `body_part_text(parsed, part)`: a text body part can have its
text stored two ways depending on how `parse_email` was called. Either
the text is right on the part (`part["content"]`), or it's in a
separate map (`parsed["bodyValues"][part["partId"]]["value"]`). This
helper checks both, so your code keeps working if the parser default
ever flips.

About `now_sent_at()`: returns the current UTC time formatted as the
ISO-8601 string `compose_email` expects for `sentAt`. One-liner instead
of `datetime.now(timezone.utc).isoformat()`.

## Reading raw headers

`parsed["headers"]` is deliberately RFC 8621 **Raw** form — byte-faithful,
*not* encoded-word-decoded (see [Conformance](#conformance)). That keeps the
header list honest for anything that needs the wire bytes, and it means any
header you read yourself may still be RFC 2047 encoded, or be a date string
nobody has parsed. Two helpers close that gap:

```python
from jmap_email import decode_rfc2047_header, parse_date

raw   = find_header(parsed, "X-Gmail-Labels")   # "=?UTF-8?Q?Re=C3=A7us?="
label = decode_rfc2047_header(raw)              # "Reçus"

when = parse_date("Mon, 8 Jun 2026 14:30:00 +0200")   # datetime | None
```

`decode_rfc2047_header` handles the mixed-charset, multi-word case and
returns a plain `str`. It is hardened against the encoded-word attacks in
the [defense matrix](#defense-matrix) — gh-114906 embedded newlines and
Mailsploit NUL truncation — which is the reason to use it over calling
`email.header.decode_header` yourself.

`parse_date` returns `None` instead of raising on the malformed dates real
archives are full of, where the stdlib `parsedate_to_datetime` throws. Use
it for any date header you read raw; the `sentAt` field is already parsed
for you, and `sent_at_to_datetime` converts *that* back to a `datetime`.

`repeated_once_only_headers(parsed)` names, lowercased and sorted, the
headers RFC 5322 §3.6 allows once (From, Sender, Message-ID, In-Reply-To,
References, Subject, Date; To, Cc and Bcc are read as one list, Reply-To
fields shown only when they agree) that the message repeats. Readers
disagree on which copy counts, so a receiver can refuse
the message with the names in its answer. It reads `parsed["headers"]`,
so it needs no `extensions=True`, unlike `DuplicateFromDefect` and
`DuplicateScalarHeaderDefect`.

## Preview extraction

`preview_text` turns an HTML or html2text-style body into the single,
display-ready line RFC 8621 §4.1.4 calls `preview`. `parse_email` already
runs it for the `preview` field (drawn from the HTML part, falling back to
the text part); call it directly for any other snippet need:

```python
from jmap_email import preview_text

line  = preview_text(body_text)                              # ≤ 256 chars
short = preview_text(body_text, max_chars=140)               # list-view snippet
html  = preview_text(body_html, content_type="text/html")    # HTML part
```

It strips HTML (dropping `<script>` / `<style>` / `<title>` / `<blockquote>`
payloads, decoding entities, unwrapping `<https://…>` autolinks), drops
`>`-quoted lines, strips markdown (ATX + setext headers, lists, emphasis,
links → label, …), and removes control characters, ANSI/terminal escape
sequences, and invisible "preheader spacer" format characters — collapsing
everything to one line. It's bounded on hostile input: the HTML strip stops
once it has the preview's worth of visible text, and `max_scan_bytes`
(128 KiB) caps a body that is almost entirely markup.

**Pass the part's `content_type`.** Two of those stages are conventions of the
plain-text wire format, not universal cleanups, so they are skipped for
`text/html`:

| Stage | `text/plain` | `text/html` |
| ----- | ------------ | ----------- |
| HTML strip (`script` / `style` / `title` / `blockquote` payloads) | yes | yes |
| `>`-quoted lines dropped | yes | no |
| markdown syntax stripped | yes | no |
| control chars + ANSI escapes removed | yes | yes |
| whitespace collapsed, truncated | yes | yes |

In an HTML part, `>`, `*` and `_` are literal characters the sender meant to
be shown, and quoted history arrives as `<blockquote>` (already suppressed
during the strip). Running the text/plain stages there deletes real content:
`&gt;` decodes to `>` before the quote filter sees it, so a line of prose
opening with a chevron is dropped whole, and `2*3=6` becomes `23=6`. The
default, `"text/plain"`, is the thorough path — an unrecognised type
(`text/markdown`, an importer blob) is still fully cleaned, so you opt *into*
the literal reading rather than out of the cleaning. `parse_email` passes each
part's own type automatically.

The result is **plain text, not HTML** — it may contain `<`, `>`, `&` (e.g.
from `x < 5 & y > 3`). Escape it before rendering inside an HTML document.

Cleaning is deliberately **structural and language-neutral**: quoted-reply
history is dropped via `>` lines and `<blockquote>` only. Locale/product
heuristics — "view in browser" boilerplate, `On … wrote:` reply
attributions, forwarded-header blocks — are left to the application layer.

## Attachment filenames

`parse_email` reports every part `name` already sanitized. A name is
read only from headers every reader reads alike, rspamd included, so the
file saved is the file it checked: the `filename` of the
`Content-Disposition` field, else the `name` of the `Content-Type` field.
Anything else gives `null`. The part is routed as a named one: an
attachment, except a first text part without `Content-Disposition:
attachment`, which RFC 8621 shows as body named or not. The cases:

- more than one of either field, or one not written as RFC 2045 writes
  it (`filename=my file.pdf`, a comment, a tab, raw bytes outside quotes);
- a name written twice, or in a plain and an RFC 2231 form with other
  extensions (with the same one, the RFC 2231 form is the name, RFC 6266
  §4.3);
- RFC 2231 pieces that do not run from 0, an encoded one after a plain
  first one, a bad `%` escape;
- RFC 2047 words among other text, or in two charsets;
- a charset not in `jmap_email.charsets`, data that does not read in it,
  a control character (in an encoded word, a control other than white
  space is a `?`).

In those charsets a dot, a digit or an ASCII letter is never part of
another character, in Python as in ICU: the two may show some characters
differently, never another extension. UTF-7, UTF-16 and ISO-2022-KR are
not among them.

When sanitizing changes the extension rspamd checked (fullwidth `ｅｘｅ`
folds to `exe`, an invisible character goes), the name's dots become `_`.

`sanitize_filename` is that same pass, exposed for names that never went
through the parser — a client-supplied one, say:

```python
from jmap_email import sanitize_filename

name = sanitize_filename(raw, max_length=255) or "unnamed"
```

It NFKC-normalizes, strips path components in both separator dialects
(`..\..\boot.ini` → `boot.ini`), removes every invisible character —
controls, bidi overrides, zero-width joiners, the BOM, lone surrogates —
replaces the characters filesystems reject, drops surrounding dots and
whitespace, and truncates while keeping the extension. The result is
safe to join onto a directory: no separator, no `..`, no leading dot (so
`.gitignore` comes back as `gitignore`), and NFKC-stable so normalizing
it later can't reintroduce any of those.

It returns `None`, never `""`, when nothing usable survives, so the
failure case can't be mistaken for a name. Pass the `max_length` your
storage enforces; the 255 default is a convention, not a promise about
your column.

Two of those steps are not cosmetic. The bidi strip:
`annexe<U+202E>gpj.exe` renders as `annexe.exe.jpg` in most file pickers
— the user sees an image, the OS sees an executable, and it is the
standard attachment spoof. And normalizing *first*: `．．／etc／passwd`
is all fullwidth characters, so it passes any ASCII-based check
untouched, then folds to `../etc/passwd` as soon as something downstream
normalizes it. Sanitize-then-normalize is the bypass; normalize-then-
sanitize is not.

A part carrying **no** filename is a different question. Per RFC 8621
`name` is `String | null`, and `parse_email` reports `null` rather than
inventing a placeholder. What to show instead — `unnamed`, a
subject-derived name, an extension inferred from the part's MIME type —
is product policy, and stays in your application.

## Validators

Want to know if a string would be accepted by `compose_email` as a
Message-ID without actually trying to compose? Use `is_valid_msg_id`:

```python
from jmap_email import is_valid_msg_id

if is_valid_msg_id(parent_header):
    reply["inReplyTo"] = [parent_header]
```

`is_valid_content_id` does the same for the `cid` of an inline attachment,
which needs no `@`. The `cid` of a received part may hold a space or an angle
bracket, and `compose_email` refuses it.

`is_valid_addr_spec` is its counterpart for addresses: `True` means one
well-formed mailbox (`local@domain`, no embedded whitespace, no comma
or semicolon splitting it in two, both halves non-empty, no `=?` or `?=`:
RFC 2047 §5 forbids an encoded word there), safe to put in a header as
it stands. A quoted-string local-part
(`"john doe"@example.com`) is accepted, since the quoting is what keeps
it a single mailbox. The parser and the composer share this predicate,
so a value one side calls an address is never one the other would mangle.

It checks the shape a mailbox-list entry requires — one bare
`local@domain` addr-spec, nothing that would split it into two
mailboxes or need quoting on the way out — but returns `True`/`False`
instead of raising. Use it for a value that must be a bare address (a
form field, an envelope recipient): `parse_address` would also accept
`Name <addr>` there.

**`True` means the value is usable as it stands.** The predicate
rejects anything `compose_email` would refuse — a line terminator, a
control character, an unquoted special. Answering `True` for
`"a@b.co\r\n"` would be handing back a header-injection payload to
anyone who writes the value somewhere other than `compose_email`. The
composer enforces the same rule: a malformed `email` value raises
`InvalidAddressError` rather than being silently cleaned, so the
predicate and the composer agree — `True` here is exactly the set of
values the composer emits unchanged.

## Parsing addresses

One parser reads every address field: `parse_email` uses it for
`from`, `to`, `cc`, `bcc`, `replyTo` and `sender`, and it is public as
`parse_addresses` (a list) and `parse_address` (exactly one mailbox).
There is no lenient mode: a value is never handed back as an address
because it was not understood, and text in display-name position never
becomes an address.

The value is cut into entries at top-level `,`. Each entry gives one
mailbox or none, in two shapes only:

- an addr-spec, with comments around it: `user@example.com (Name)`. A
  trailing comment is the name (RFC 8621 §4.1.2.3);
- `[display-name] <addr-spec>`, with only comments and white space
  after the `>`. The address is the one in the brackets, the one DMARC
  reads. A display name that is not an RFC 5322 phrase, as in
  `victim@bank.com <attacker@evil.co>`, is dropped.

Any other entry gives nothing: two angle-addrs, a stray `<` or `>`, an
unclosed quoted-string, comment or domain-literal. An unclosed `<` ends
at the next `,` or `;` (unless it opens a source route), so it costs
its own entry and not the rest of the list. Obsolete syntax with one
reading is accepted (RFC 5322 §4): a source route, dots in a display
name, comments and folding white space around the dots and the `@` of
an addr-spec. White space *between two words* of an addr-spec is not an
address.

```python
parse_addresses("a@x.com, Bob <b@y.com>")     # [("", "a@x.com"), ("Bob", "b@y.com")]
parse_addresses("victim@bank.com <a@evil.co>") # [("", "a@evil.co")]
parse_addresses("Bank <victim@bank.com")       # []
parse_address("a@x.com, b@y.com")              # ("", ""): two mailboxes
parse_address("no-at-sign")                    # ("", "")
```

Other rules:

- **`;`** ends a group, and separates entries outside one. RFC 5322
  does not allow that use, but broken senders write
  `a@x.com; b@y.com`, and most readers (the reference parsers,
  Thunderbird, Postfix) split there. Reading
  it as one entry would give nothing; reading it as two agrees with
  them. A group whose name is not a phrase gives no mailbox at all.
- **RFC 2047 encoded-words** are decoded in display names only, after
  the value has been cut, so an encoded `@`, `,` or `<` cannot create
  an address or a separator. An encoded-word in an addr-spec makes the
  entry give nothing.
- **A name that is the address** (`"a@x.com" <a@x.com>`, ASCII case
  ignored) is dropped. A name holding *another* address is kept as
  text: it is never read as an address.
- In names, as in subjects, a control other than white space is a `?`,
  each run of line breaks and tabs is one space, and the bidi
  embeddings, overrides and isolates are removed.
  `clean_display_name` applies this to a name already decoded, to clean
  names stored before; `UNSAFE_NAME_CHARACTERS` lists the characters a
  name never holds.
- `parse_address` refuses anything but exactly one mailbox, groups
  included, so `parse_address(v)[1]` is an address or `""`.

`len(parse_addresses(header))` is at most the number of separators
plus one, and is smaller when an entry gives nothing.

### Who sent it: `single_from_address`

Use `single_from_address(email)` wherever the author is an identity
(authentication, trust, display as the sender, auto-replies), not the
first entry of `email["from"]`. It returns the author when the message
has exactly one `From` field holding exactly one mailbox, else `None`
(`Doe, John <j@x.com>` too: one address to rspamd, two entries to the
stdlib), or when its domain is one readers may read otherwise
(`MalformedFromAddressDefect`: `ceo@bank .test` is `ceo@bank.test` here).
With `a@x.com, b@y.com`, readers disagree on whose domain was checked
(OpenDMARC reads only the first address; RFC 9989 §11.5 describes the
bypass). For a parsed message it reads the raw header again: when you
parsed it with custom options, pass them again
(`single_from_address(parsed, options=options)`), or the defaults apply.
For a dict you built, `email["from"]` must hold exactly one entry, whose
address passes `is_valid_addr_spec`. `compose_email` refuses any other
`from`, white space around the address aside.

### Address lookup keys

`normalize_address`, `normalize_domain` and `ascii_lower` give the form
to look an address up or compare it by, never one to send. They split
at the last `@`, so a quoted local part (`"a@b"@example.com`) survives,
and fold case on ASCII only: `str.lower()` maps U+212A KELVIN SIGN to
`k`, which merges addresses that are not the same (CVE-2019-19844). A
non-ASCII domain becomes its A-label, UTS 46 non-transitional (`faß.de`
gives `xn--fa-hia.de`, not `fass.de`).

### Formatting addresses for display

`format_address(name, email)` and `format_address_list(addresses)` go the
other way — from parsed values to a display string for a human, not a
header for the wire.

```python
from jmap_email import format_address, format_address_list

format_address("Alice", "alice@example.com")      # "Alice <alice@example.com>"
format_address("Hara, Alice", "a@example.com")    # '"Hara, Alice" <a@example.com>'
format_address("", "alice@example.com")           # "alice@example.com"

format_address_list(parsed["to"])                 # "Alice <a@x.co>, b@x.co"
```

A display name is quoted only when it needs to be, and an entry with no
name reduces to the bare addr-spec, so the output reads the way a mail
client shows it.

A display name holding an encoded word (`=?utf-8?B?…?=`) is always quoted:
a reader that decodes it there still reads one mailbox, never the decoded
text as an address. `compose_email` decodes such a word, as the stdlib
header code does, and writes the decoded text encoded again: the name
`=?utf-8?q?H=C3=A9l=C3=A8ne?=` is sent as `Hélène`, not as the literal
text, and `=?utf-8?B?ZXZpbEB4LmNv?=` as `evil@x.co`, a name.

`compose_email` already formats addresses for the messages it builds, so
these are not needed on the send path. They exist for text you write
*around* a message: the `From:`/`To:`/`Cc:` block of a forwarded-message
attribution, a "replying to" line, an audit log entry.

`format_address_list` takes an `EmailAddress[]` — `parsed["to"]`,
`parsed["cc"]`, … — and returns `""` for an empty list. It does **not**
accept `None`, which is what those fields hold when the header is absent,
so guard with `parsed["cc"] or []`.

## Defense matrix

The parser explicitly defends against the documented attack classes
below. See the `tests/` directory for regression coverage of each.

- **CVE-2023-27043** — `parseaddr`/`getaddresses` display-name confusion,
  in both its forms: the multi-tuple split (`"a@b.co" <real@you.com>`,
  where the authoritative angle-addr is taken rather than the first
  tuple) and the unclosed-comment variant
  (`victim@bank.com( <attacker@evil.co>`, where the comment eats the
  angle-addr and leaves only the display-name-as-addr-spec: refused).
  More generally, text in display-name position never becomes an
  address; `tests/test_address_list.py` checks it on every string of up
  to six tokens built around a victim and an attacker address
- **Multiple authors** (RFC 9989 §11.5): `From: a@x.com, b@y.com`
  passes DMARC for the domain a relay checked while a client shows the
  other one; `single_from_address` gives no author for it
- **CVE-2019-19844**: Unicode case folding merging two addresses
  (`ascii_lower`, `normalize_address`)
- **CVE-2019-16056** — multiple-`@` addr-spec: an allowlist keyed on the
  domain talked into accepting one it meant to deny
- **CVE-2023-36632** — `parseaddr` `RecursionError` on nested comments
- **CVE-2026-30227** (MimeKit) — CR/LF in a quoted-string local-part;
  the same shape reached this library as an addr-spec carrying a space
  or a comma, which is two mailboxes rather than one
- **CVE-2023-51764** — SMTP smuggling. Some receivers accept `\n.\n` as
  a DATA terminator, so a composer that emitted a bare LF would mint the
  vector out of body text; our output is strictly CRLF, asserted
- **CVE-2025-52488** — Unicode normalization bypass: compatibility forms
  that survive an ASCII check and fold to `../` afterwards
  (`sanitize_filename` normalizes *before* it sanitizes)
- **CVE-2024-6923** — header-injection via embedded newlines (compose)
- **CVE-2024-21742** — Apache James `\r\n` in fields
- **CVE-2024-23184** — Dovecot unbounded address-list allocation
- **CVE-2002-1337** — Sendmail `crackaddr` nested-comments shape
- **CVE-2002-2325** — Pine empty-boundary infinite loop
- **gh-114906**     — embedded newline in RFC 2047 encoded-word
- **gh-136063**     — quadratic-time hot spots in `_header_value_parser`
- **gh-137687**     — base64 padding `==` truncation
- **PortSwigger "Splitting the Email Atom"** (DEF CON 32 2024) —
  encoded-word smuggling of structural chars (`@`, `,`, `<`, `>`, NUL)
- **Inbox Invasion (CCS '24)** — duplicate boundary parser confusion
- **Two programs reading different bodies**: the multipart split,
  part headers, transfer encodings and charsets are read only where
  readers read them alike (`inv=\rJUNK\noice` was shown as "invoice"
  where rspamd read "invJUNK"; it is now not shown). See
  [The MIME tree](#the-mime-tree)
- **Mailsploit** — NUL-byte truncation in encoded-words
- **USENIX 2020 "Weak Links in Auth Chains"** — duplicate `From:`,
  group-syntax, CFWS-in-address handling
- **CVE-2026-1299** — `BytesGenerator` header injection via unquoted
  newlines. Fixed in CPython 3.14.3, below this package's 3.14.10 floor,
  so the floor is what defends it, not our code

## Compatibility

- **Python** 3.14.10+ (see [Why a Python 3.14.10 floor?](#why-a-python-31410-floor))
- **Platforms tested in CI:** Linux on x86_64 and arm64
- **macOS / Windows / PyPy / free-threaded build:** untested; expected
  to work since the package has zero compiled extensions and a single
  pure-Python runtime dependency (`idna`). Reports of breakage welcome
  via the issue tracker.

## Performance and concurrency

- **Thread-safe** at the public API level. Module-level state
  (`_HEADER_FACTORY`, `_POLICY`) is constructed once at import and
  never mutated after.
- **No I/O.** Every entry point operates on in-memory bytes or dicts.
- **No global rate limits or singletons** beyond the immutable
  registries above. Multiple processes / asyncio tasks may call
  `parse_email` / `compose_email` concurrently without coordination.

Ballpark wall time on an Apple M2 (single thread, in-process):
≈ 0.4 ms per typical 5 kB inbound message; ≈ 1 ms per 100 kB MIME
multipart with embedded images. Use your own corpus to measure for
your workload — message-shape variation dominates.

## Examples

Runnable scripts under `examples/`:

- `examples/parse_and_print.py` — parse raw bytes and pretty-print the
  JMAP shape
- `examples/import_eml_safely.py` — read an `.eml` off disk, handle
  the `None` failure path, surface defects, print key fields
- `examples/compose_with_attachment.py` — compose a multipart message
  with a regular attachment
- `examples/inline_image_roundtrip.py` — compose + re-parse a message
  with an inline image, asserting the CID survives
- `examples/encoded_word_subject.py` — compose a non-ASCII Subject
  and re-parse it

## Development

The repository ships a docker-compose-based test environment so the
package can be exercised against the exact Python / pytest / hypothesis
versions CI uses:

```bash
make test-jmap-email        # run the full test suite (zero infra deps)
make typecheck-jmap-email   # static check via Astral's `ty` (Rust)
```

To run tests outside docker:

```bash
cd src/jmap-email
pip install -e '.[dev]'
pytest                       # default selection, fuzz tests excluded
pytest -m fuzz               # property-based / Hypothesis fuzz
ruff check .
ruff format --check .
```

See `CONTRIBUTING.md` for the contribution workflow.

## License

MIT — see `LICENSE`.

## Versioning

Semantic. Public API is everything exported in `jmap_email.__all__`;
anything prefixed with `_` is internal and may change between patch
releases.

`__version__` is exposed at the module level.

## Security

Security-sensitive reports go through GitHub Security Advisories — see
`SECURITY.md` for the disclosure policy.
