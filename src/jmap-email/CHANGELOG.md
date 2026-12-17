# Changelog

All notable changes to `jmap-email` are documented here.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.0] - Unreleased

### Changed

- **Breaking:** Python 3.14.10 or later is required (was 3.14.6), the
  release CI tests on. `parse_date` and the composer's date coercion no
  longer catch the `OverflowError` that `parsedate_to_datetime` raised
  before 3.14.7 for an out-of-range year or zone.
- **Breaking:** a new address-list parser reads every address field
  (`from`, `to`, `cc`, `bcc`, `replyTo`, `sender`) and backs
  `parse_addresses` / `parse_address`. Text in display-name position
  never becomes an address any more. Each entry gives one mailbox or
  none, and only in two shapes: an addr-spec with comments, or
  `[display-name] <addr-spec>` with nothing but comments after the `>`.
  `victim@bank.com <attacker@evil.co>` gives `attacker@evil.co`; two
  angle-addrs, a stray `<` or `>`, or an unclosed quote, comment or
  literal give nothing. An unclosed `<` ends at the next `,` or `;`
  instead of taking the rest of the list. See "Parsing addresses" in
  the README.
- **Breaking:** `parse_address(value, lenient=True)` is removed. It
  handed back input it could not parse as an address.
- **Breaking:** `parse_address` accepts exactly one mailbox. A list, or
  a group, gives `("", "")`. It takes `options=`, for
  `max_address_list_bytes`.
- **Breaking:** `is_valid_addr_spec` refuses an address holding `=?` or
  `?=`, which the parser already left out of every address field (RFC
  2047 §5). `compose_email` wrote a sender its own reader then dropped.
- `max_address_list_bytes` counts bytes, as `max_header_value_bytes` does.
  It counted characters, up to four times as many bytes.
- `;` separates entries outside a group, the way most readers and
  filters split broken `a@x.com; b@y.com` lists. A group whose name is
  not a phrase gives no mailbox.
- Comments and folding white space around the dots and the `@` of an
  addr-spec are accepted (`user (c) @ x . com`, RFC 5322 §4.4). Other
  white space (NBSP, VT, U+2028...) is not folding white space, and makes
  no address.
- A display name that is the address itself, ASCII case ignored, is
  dropped.
- A message id longer than 998 characters is dropped from `messageId`,
  `inReplyTo` and `references`: a msg-id cannot be folded, so no
  conforming writer sends one longer than a line (RFC 5322 §2.1.1).
- `subject` and display names are one line: each run of line breaks and
  tabs, with the spaces around it, becomes one space. The other C0 and C1
  controls and DEL become `?` in every decoded header value, as rspamd
  shows the C0 ones and DEL: removed, `inv\x01oice` was shown as "invoice"
  while rspamd scanned "inv?oice". The bidi embeddings, overrides and
  isolates (U+202A to U+202E, U+2066 to U+2069) are removed from subjects
  and display names. The bidi marks stay.
- `decode_rfc2047_header` unfolds before decoding, not after: a line break
  followed by a space inside an encoded word is kept as text.
- Encoded words are decoded only where every reader decodes them alike,
  rspamd 4.3.3 included: words as RFC 2047 writes them (a token charset,
  `B` and whole base64 groups, or `Q` and the text §4.2 allows), when no
  `=?` outside them starts something else, in a charset of
  `jmap_email.charsets`. Otherwise the value stays as written. Words with
  only white space between them are joined, and so are their bytes when
  they share a charset (but for ISO-2022-JP), so a character split across
  two words is read whole.
- **Breaking:** raw 8-bit header bytes are read as rspamd reads them, in
  address fields and in the `headers` of the message and of its parts:
  UTF-8, each malformed sequence as U+FFFD (rspamd writes one per byte,
  so the count may differ). One such byte used to have
  the whole value read as Latin-1, its UTF-8 shown garbled (`ZoÃ«`).
- The top-level header section is read here, the way DKIM verifiers read
  it, and so is each part's: the stdlib's parser no longer reads them, and
  the fields read are stored as it would store them. White space before
  the colon is read
  (`Subject : x`, RFC 5322 §4.5 obsolete syntax, which receivers must
  accept): the stdlib ended the headers there, or dropped `From :x` as an
  mbox line. A lone CR does not end a line: it reads as a space and gives
  `LoneCarriageReturnInHeaderDefect`. A folded first line is skipped and
  gives `FirstHeaderLineIsContinuationDefect`. rspamd reads both
  otherwise, as it does a line that is not a field
  (`MissingHeaderBodySeparatorDefect`).
- Repeated `To`, `Cc` and `Bcc` fields are merged into one list (RFC 5322
  §4.5.3). Only the first was read. Each is parsed on its own, so a broken
  one does not run into the next, and together they are held to
  `max_address_list_bytes`. `Resent-*` fields are not merged.
- **Breaking:** an address field that is present but holds no address
  gives `[]`, not `null` (RFC 8621 §4.1.3): `null` means the field is
  absent.
- **Breaking:** a part's name is read only from headers every reader
  reads alike, rspamd 4.3.3 included, so the name it checks is the name
  saved: one `Content-Disposition` and one `Content-Type` field written
  as RFC 2045 writes them, a name written once (or as a plain and an RFC
  2231 form with the same extension), in a charset where a dot is never
  part of another character. Otherwise `name` is `null` and the part
  stays an attachment (see "Attachment filenames" in the README). 0.3.0
  always took `filename*` (RFC 6266 §4.3, an HTTP rule):
  `filename=a.txt; filename*=UTF-8''a.exe` was checked as `a.txt` and
  saved as `a.exe`. In a quoted value a backslash escapes the next
  character (`"a\\b"` is `a\b`). When sanitizing gives the name an
  extension other than the one rspamd checked (fullwidth `ｅｘｅ`, an
  invisible character), its dots become `_`.
- **Breaking:** `disposition` is `inline` or `attachment`: a type not
  known (`form-data`), a field that does not read and several fields are
  `attachment` (RFC 2183 §2.8). rspamd does not scan as text a part it
  reads as an attachment, which was shown inline.
- **Breaking:** the body is split into parts and decoded only where every
  reader does it alike, rspamd 4.3.3 included, and no longer by the
  stdlib: what the spam filter scanned is what the reader is shown. Where
  readers may differ, less is shown. See "The MIME tree" in the README.
  In detail:
  - A `Content-Type` is read when it is a type, a subtype and `;`
    parameters as RFC 2045 writes them, white space around the `/` and
    tabs between parameters aside, and only when every `Content-Type` of
    the part is the same. Otherwise the part is an attachment of type
    `application/octet-stream` (`MalformedContentTypeDefect`,
    `ConflictingContentTypeDefect`): rspamd reads `text` as `text/plain`,
    `application/pdf (c)` as `application/pdf`, and the first or a later
    multipart of several. It is empty when a value mentions a multipart.
  - A multipart is split only at the lines that are `--`, its boundary,
    `--` when closing, and white space. One with no `boundary`, several
    that differ, one in RFC 2231 or RFC 2047 form, or one ending in a space or holding
    a control, a quote, a backslash, a `;` or a non-ASCII character is not
    split. A line rspamd takes for a delimiter and the stdlib does not
    (another case, after the closing delimiter, after a lone CR, past
    100 000 `--` lines), or a boundary ending in `--`, leaves no part shown
    (`AmbiguousDelimiterDefect`).
  - A part's header section is read only when every line of it is a
    field and an empty line ends it, with no lone CR or NUL; otherwise the
    part is an empty attachment of type `application/octet-stream`
    (`MalformedPartHeaderDefect`).
  - `max_mime_nesting_depth` defaults to 31 (was 100), the deepest rspamd
    splits. The parts of a multipart at that depth are kept.
  - `max_mime_parts` counts the message itself when splitting, as the
    walks that report the parts count it.
  - The delimiter lines are found once for the whole body, so the 0.3.0
    workaround for the stdlib's cost per nesting level (`_FastSubFile`) is
    gone.
- **Breaking:** a body is decoded only under a `Content-Transfer-Encoding`
  of the part itself that is a name of RFC 2045 §6.1, case and white space
  around it aside, and only when decoders read it alike: base64 in whole
  groups padded at the end only, once what is not of its alphabet is
  removed; quoted-printable whose every `=` is before two hex digits or a
  line break. Otherwise the body is not shown, as rspamd decodes it
  anyway: a text part shows no text and sets `isEncodingProblem`, an
  attachment is empty. So is a part without an encoding whose data looks
  like base64 in a multipart whose encoding is base64 or not read
  (rspamd decodes it with that base64), a part whose header section
  does not read (`MalformedPartHeaderDefect`), and one whose
  `Content-Type` does not read and mentions a multipart. In base64, text
  after a padded group was shown readable while rspamd scanned it
  decoded, as garbage. In quoted-printable, `inv=\rJUNK\noice` was shown as `invoice`
  while rspamd scanned `invJUNK`, and the raw form of a damaged body
  breaks words and links where rspamd does not. uuencode is no longer
  decoded.
- **Breaking:** text is read only in a charset of `jmap_email.charsets`,
  in bodies, encoded words and RFC 2231 parameters: those where Python
  reads each ASCII character as ICU 76, which rspamd reads with, does.
  Labels rspamd reads as UTF-8 (none, `us-ascii`, labels it does not know
  such as `unknown-8bit`) read as UTF-8. A body in another charset shows
  no text and sets `isEncodingProblem`: with `charset=unicode_escape`,
  `\x69nvoice` was shown as "invoice" while rspamd scanned the
  backslashes.
- **Breaking:** a text body that is not valid UTF-8 and has no charset, or
  one read as UTF-8, is read in `ParseOptions.fallback_charset`
  (windows-1252 by default) and sets `isEncodingProblem`. It was read as
  UTF-8, each malformed sequence as U+FFFD. With `fallback_charset=None`,
  for an rspamd without the MPA's patch, which guesses the charset (CED),
  it shows no text. A NUL in body text is
  shown as U+FFFD: rspamd scans `c<NUL>l<NUL>i<NUL>c<NUL>k` with its NULs,
  as no word.
- A part whose MIME parameters the stdlib cannot read (an RFC 2231
  section number past the int digit limit) is kept without a name.
  It used to abort the body walk, dropping that attachment and every
  later part with only a `BodyStructureWalkError` defect.
- **Breaking:** `_ext.defects` no longer holds the defects the stdlib
  records while splitting or decoding a body (`InvalidBase64PaddingDefect`,
  `InvalidBase64CharactersDefect`, `InvalidBase64LengthDefect`,
  `MultipartInvariantViolationDefect`, ...): it does neither any more.
  Damaged encodings give `InvalidBase64Defect` and
  `InvalidQuotedPrintableDefect`. The damage this parser finds keeps the
  stdlib name where one exists (`StartBoundaryNotFoundDefect`,
  `CloseBoundaryNotFoundDefect`, `MisplacedEnvelopeHeaderDefect`, ...).
- **Breaking:** `EmptyBoundaryDefect` is now `NoBoundaryInMultipartDefect`,
  the stdlib's name. It still covers a multipart whose `boundary` is
  absent or empty.
- **Breaking:** `compose_email` refuses a `from` that does not hold
  exactly one address (`InvalidAddressError`). It used to write the
  first entry with an address and drop the others.

### Added

- `ParseOptions.fallback_charset`: the charset to decode a text part with
  when it claims UTF-8 (or has no charset) but is not valid UTF-8.
  Default `windows-1252`. It must match the `fallback_charset` setting of
  the rspamd that scanned the message (a patch to rspamd 4.3.3, in the
  MPA): the default matches only an rspamd with that patch. None for a
  stock rspamd: such text is then not shown.
- `isEncodingProblem: true` on a part of `textBody`, `htmlBody` or
  `attachments` whose content is not shown as the spam filter read it:
  withheld (empty), or text whose charset does not read it. Absent
  otherwise. With `body_values=False` it is the only place the flag is,
  and attachments have no `bodyValues` entry.
- `single_from_address(email, options=)`: the author when the message has
  exactly one `From` field holding one mailbox, else `None`. Use it, not
  the first `from` entry, wherever the author is an identity (RFC 9989
  §11.5).
- `repeated_once_only_headers(email)`: the RFC 5322 §3.6 fields
  (From, Sender, Reply-To, To, Cc, Bcc, Message-ID, In-Reply-To,
  References, Subject, Date) that occur more than once at the top level.
- `InvalidAddressDefect`: an entry of an address field gives no mailbox,
  so the list reported is shorter than the one written.
- `MalformedFromAddressDefect`: a `From` domain with white space or a
  comment between its dots, a source route, a byte that is no UTF-8, or
  a non-ASCII domain that IDNA maps to another. rspamd checks DMARC on
  `bank .test`, which cannot fail, where the reader is shown `bank.test`.
- `MultipleFromAddressesDefect`: a `From` field with more than one entry
  rspamd reads as an address, an `@` or a `<` outside quotes and comments
  (`ceo@bank.test, <>` is two). rspamd checks no DMARC on it.
- `MalformedContentTypeDefect`: a `Content-Type` not written as RFC 2045
  writes it. The part is an attachment of type `application/octet-stream`,
  empty when the value mentions a multipart, which rspamd may split and
  scan part by part.
- `MalformedPartHeaderDefect`: a part's header section readers may read
  otherwise (a line that is no field, a lone CR, a NUL, no empty line
  after the fields). The part is an empty attachment of type
  `application/octet-stream`.
- `AmbiguousDelimiterDefect`: a line a lenient reader takes for a
  delimiter and this parser does not (another case, after the closing
  delimiter, after a lone CR, past 100 000 `--` lines), or a boundary
  ending in `--`. No part of the message is shown.
- `ConflictingAttachmentExtensionDefect`: a part's names (`filename`,
  `filename*`, `name`) end in different extensions. Every value is read,
  from each `Content-Disposition` and `Content-Type` field written as RFC
  2045 writes them, and compared decoded: Thunderbird's `name="=?UTF-8?…?="` with the
  same name in `filename*` agree. `ConflictingAttachmentNameDefect` no
  longer flags one name written in raw UTF-8 and in an RFC 2231 or 2047
  form.
- `InvalidBoundaryDefect`: a `boundary` ending in a space, or holding a
  quote, a backslash, a `;` or a non-ASCII character. The multipart is not
  split. With a control character or a byte that is not UTF-8, the
  `Content-Type` is malformed instead.
- `ConflictingContentTypeDefect`, `ConflictingTransferEncodingDefect` and
  `ConflictingBoundaryParameterDefect`: a repeated `Content-Type`,
  `Content-Transfer-Encoding` or `boundary` whose values differ, next to
  the `Duplicate...` defect that a repeat of one value also gives. A
  charset is compared without case; the values of a repeated parameter
  keep their order. `Content-Type` values that differ give an attachment
  of type `application/octet-stream`, `boundary` values that differ a
  multipart not split.
- `NulInHeaderDefect`: a NUL in a MIME header, or in what a reader may
  take for a part's header section.
- `InvalidMultipartContentTransferEncodingDefect`, the stdlib's name: a
  multipart whose `Content-Transfer-Encoding` is not 7bit, 8bit or binary.
  With base64, rspamd decodes its parts that have none as base64 when
  they look like it: those are not shown.
- `EncodedWordInBoundaryDefect`: `=?` in a multipart's `boundary`, which
  rspamd decodes and the stdlib does not. The multipart is not split.
- `Rfc2231BoundaryDefect`: a `boundary` in RFC 2231 form (`boundary*=`,
  `boundary*0`, `boundary*1`...), whose charset readers apply differently
  (rspamd converts `boundary*=iso-8859-1''%E9` to `é`), and whose pieces
  they join differently. The multipart is not split.
- `InvalidQuotedPrintableDefect` and `InvalidBase64Defect`: damaged
  encoded data (RFC 2045 §6.7, §6.8), which decoders read differently.
  The body is not shown.
- `UNSAFE_NAME_CHARACTERS`: what display names lose, for a store to clean
  the names it kept from earlier versions.
- `ascii_lower`, `normalize_address` and `normalize_domain`: lookup and
  comparison keys for addresses, without Unicode case folding
  (CVE-2019-19844).

### Fixed

- `compose_email` no longer emits an empty `Sender:` for a `sender` entry
  whose `email` is only white space; the entry counts as absent.
- An attachment `content` that is neither str nor bytes raises
  `AttachmentError` instead of a bare `KeyError`.

### Known issues

- With `body_structure=True`, `bodyStructure` still lists the parts as
  split here, with their types and names, when a defect such as
  `AmbiguousDelimiterDefect` leaves no part shown in `textBody`,
  `htmlBody` and `attachments`. Refuse such messages, or do not show
  `bodyStructure` for them.

### Testing

- 100% line and branch coverage, enforced. Unreachable branches were
  removed rather than excluded.
- `tests/test_address_list.py`: independent lexer oracles and invariants
  checked on every string of up to six tokens built around a victim and
  an attacker address (about 1.6M strings), on every string of up to
  five list tokens (about 1.5M), on generated lists whose mailboxes are
  known, against the stdlib parser on plain input, and on damaged input;
  plus a table pinning one row per address rule.
- `tools/rspamd-diff` compares what is shown with what rspamd 4.3.3
  scanned. On the SpamAssassin public corpus (5546 messages) and on
  20000 generated hostile messages, no accepted message shows a part, a
  word or an attachment name rspamd did not scan.

## [0.3.1] - 2026-09-11

### Fixed

- A sender-chosen charset can no longer sink a message. `bytes.decode`
  rejects some charsets with an exception that is not
  `UnicodeDecodeError`, and the two decode sites only caught that one:
  `idna` and `undefined` are registered codecs that refuse the call
  itself (bare `UnicodeError`), and an embedded NUL raises `ValueError`.
  A single `Subject: =?idna?B?...?=` header made `parse_email` return
  `None` — the whole message lost — and the same charset on a body part
  dropped every body part with a `BodyStructureWalkError` defect. Both
  sites now fall back to UTF-8 with replacement, as they already did for
  an unknown charset.

- An out-of-range `Date:` can no longer sink a message on Python 3.14.6.
  `parsedate_to_datetime` raised `OverflowError` for a numeric zone or
  year too large for the C int behind `timedelta`/`datetime`, and neither
  `parse_date` nor the composer's date coercion caught it — a header such
  as `Date: Mon, 1 Jan 2024 00:00:00 +99999999999999999999` unwound into
  `parse_email`'s catch-all and returned `None`. CPython 3.14.7 turned it
  into a `ValueError`
  ([gh-153406](https://github.com/python/cpython/issues/153406)); both
  are now caught, so the fix applies across the supported range rather
  than by raising the floor.

### Testing

- Fuzz strategies now cover date-shaped input and hostile charset names.
  The previous strategies were generic evil text, which never survives
  `parsedate_tz` (0 of 20000 samples produced a date tuple) and never
  forms a well-formed encoded-word, so neither branch above was reachable.
- Fuzz tests now fail when the parser's catch-all handlers fire. Every
  oracle accepts `None` and a body-less message, so an internal exception
  used to read as a pass.

## [0.3.0] - 2026-08-05

### Changed

- **Breaking:** the package is no longer dependency-free: IDNA encoding
  (`ComposeOptions(idna_encode_domains=True)`) now uses the
  [`idna`](https://pypi.org/project/idna/) package (UTS 46,
  non-transitional) instead of the stdlib IDNA2003 codec. The accepted
  range is `idna>=3.7,<4` — the floor is the CVE-2024-3651 fix, the cap
  keeps a future UTS 46 revision from changing what a domain encodes to
  without a release here. Deviation code points are no longer
  folded — `faß.de` encodes to `xn--fa-hia.de` instead of silently
  becoming the *distinct* registrable domain `fass.de` (likewise the
  Greek final sigma) — and labels IDNA2008 disallows (emoji) are now
  refused. Empty labels, over-long labels, and a trailing root dot are
  refused as before.

- **Breaking:** `parse_email` returns `None` when any header field
  exceeds `max_header_value_bytes` (previously the value was truncated
  and the message parsed).
- `decode_rfc2047_header` bounds its own input at
  `max_header_value_bytes`: the stdlib's `decode_header` is O(n²) in the
  number of encoded-words, and attachment filenames reach it untruncated.
- The unexported `MAX_*` mirror constants on `jmap_email.parser` are
  removed; read the fields on `DEFAULT_PARSE_OPTIONS` instead.
- **Breaking:** `compose_email`'s `keep_bcc` argument moved into a
  `ComposeOptions` bundle as `emit_bcc`, for symmetry with `ParseOptions`:
  `compose_email(jmap, options=ComposeOptions(emit_bcc=True))`.
  `in_reply_to` and `prepend_headers` stay keyword arguments.
- **Breaking:** `compose_email`'s `allow_extensions` argument is removed;
  `_ext` is always accepted. The composer never read it, so the flag could
  reject input but never change output.
- `msgid_chain` drops entries it cannot write into a header (line
  terminator, internal whitespace, nested angle bracket) instead of
  emitting them. Well-formed ids, including `<foo$@local@domain>` and
  `<12345>`, are unaffected.
- `sent_at_to_datetime` always returns a tz-aware datetime; naive input is
  stamped UTC. A naive return made comparison with an aware datetime raise.
- `preview_text` no longer lets a line-anchored markdown construct span
  lines: `"alpha\n-\n-\n-\nbravo"` was previewing as `alpha bravo`,
  now `alpha - - - bravo`.
- The shape accessors accept only a `list`; a tuple or generator now
  returns the empty default.

### Added

- `ComposeOptions` / `DEFAULT_COMPOSE_OPTIONS`, the compose-side peer of
  `ParseOptions`: frozen, hashable, `dataclasses.replace`-able.
  - `idna_encode_domains` (default `False`) — IDNA-encodes a non-ASCII
    **domain** to its A-label (`contact@exemplé.fr` →
    `contact@xn--exempl-gva.fr`), the only form 7-bit SMTP and the MX
    lookup carry. Nothing in the stdlib does this conversion.
  - `allow_8bit` (default `False`) — emits non-ASCII bodies as 8-bit.
    Needs 8BITMIME (RFC 6152) on the hop.
  - `allow_smtputf8` (default `False`) — emits UTF-8 headers (RFC 6532)
    and permits a non-ASCII local part. Needs SMTPUTF8 (RFC 6531) on the
    hop. Implies `allow_8bit`.

  The `allow_*` pair names hop capabilities this library does not
  discover; the defaults assume nothing and emit pure-ASCII 7-bit. They
  are permissions, not instructions — an all-ASCII message composes
  byte-identically either way. See the README for the
  compose-both-and-fall-back pattern.
- `sanitize_filename` is now public, for names that never went through
  `parse_email`. Returns `None`, never `""`. A nameless part still reports
  `name: null`; synthesizing a placeholder stays consumer policy.
- `is_valid_addr_spec` is now public and shared by the parser and the
  composer: `True` means one well-formed mailbox, usable as it stands.
- Sixteen `_ext.defects` markers for MIME constructs different parsers
  resolve differently, from the *Inbox Invasion* (CCS '24) and *Email
  Smuggling* (2025) evasion catalogues. See the README table.
  `message/rfc822` is deliberately unmarked — it fires on every forward.

### Fixed

- **Remote DoS: deeply nested MIME.** `BufferedSubFile.readline` tests
  every body line against every ancestor predicate, making the stdlib
  parse O(depth × lines). `_FastSubFile` skips that scan for lines that
  cannot be a delimiter: cost flat in depth, identical output.
- **Sender forgery via header truncation.** Header values were cut at a
  byte bound and *then* parsed, so a padded `From` could be made to
  parse to an address nobody sent — which became the stored sender and
  the DKIM alignment domain. Over-long fields are now rejected; address
  lists cut back to a top-level separator and record
  `AddressListTruncatedDefect`.
- **A display name could become a recipient**, two ways: the quoting check
  treated a lone `"` as an already-quoted name, and RFC 2047 decoding
  happened after the quoting decision, so `=?utf-8?B?ZXZpbEB4LmNv?=`
  went out unquoted and decoded to a second mailbox.
- **An unclosed comment let a display name become the parsed sender.**
  `From: victim@bank.com( <attacker@evil.co>` reported `victim@bank.com`.
  CVE-2023-27043 by another route; such headers are now refused.
- **Addr-spec validation was too loose.** A comma made one value two
  recipients; RFC 5322 specials (`( ) [ ] : \`) unquoted changed the
  recipient count or mutated the address; an unterminated quoted-string
  local-part swallowed the next recipient; a control character was
  silently cleaned and a different address emitted.
- **Non-ASCII addr-specs were silently mangled** into encoded-words that
  RFC 2047 §5 forbids. Now converted under `idna_encode_domains` /
  `allow_smtputf8`, or refused.
- **MIME boundaries now come from a CSPRNG**, not Mersenne Twister.
- **Quadratic matching reachable from attacker input.** The angle-addr
  check ran `<[^<>]*@[^<>]*>`, where both halves can match `@`, so a `<`
  followed by a run of `@` made the engine try every split point — one
  96 KiB message cost ~43s of CPU in `parse_email`. The markdown link and
  autolink patterns had the same shape: at `max_chars=65536` a body of
  repeated `[` or `<` cost 65s and 114s in `preview_text`. All are now
  anchored or bounded, and linear.
- **Malformed shapes raised `AttributeError` before being wrapped.**
  `format_address_list` and the attachment partition called `.get` on
  entries that need not be dicts, so `{"to": "x"}` logged a full traceback
  on every call — a log-flooding vector. Address entries that are not
  dicts are skipped; a non-dict attachment raises `AttachmentError`,
  since dropping one is invisible data loss.
- **The null-safe accessors could raise** on a truthy non-iterable
  `headers` or a non-string header name.
- `parse_email` threads `options=` into address parsing, so
  `max_address_list_bytes` applies on the entry point that meets hostile
  mail; and defects are harvested after body parsing, so decode-time
  defects are no longer dropped.
- RFC 6266 §4.3: `filename*` now wins over `filename`.

### Internal

- Four new Hypothesis suites under `pytest -m fuzz` (parse/compose seam,
  wire round-trip, filenames, helpers) plus `test_ambiguity_defects`.
  Fuzz phases are Hypothesis's defaults now, so failures shrink and
  replay instead of vanishing.
- `preview_text` gained wall-clock complexity guards: the line-anchored
  patterns were quadratic in the head, whose size scales with `max_chars`.

## [0.2.0] - 2026-07-22

### Added

- `ParseOptions.max_preview_chars` (default 256, the RFC 8621 §4.1.4
  ceiling) caps the length of the server-set `preview` excerpt. Lower it
  via `options=` to produce a shorter preview (e.g. a list-view snippet).
- `ParseOptions.max_preview_scan_bytes` (default 128 KiB) bounds the body
  text scanned for the `preview`, so a body that is almost entirely markup
  (which never reaches the text budget) can't run the extractor away.
- `preview_text` helper (also used internally for the `preview` field):
  turns HTML/markdown body text into a single, display-ready line. It strips
  HTML (dropping `<script>`/`<style>`/`<title>`/`<blockquote>` payloads and
  unwrapping markdown autolinks), drops `>`-quoted text/plain lines, strips
  markdown
  (incl. ATX + setext headers), collapses whitespace, and removes control
  characters, ANSI/terminal escape sequences, and invisible format-character
  "preheader spacers" (soft hyphen, ZWSP/ZWNJ, word joiner, BOM).
- `preview_text(..., content_type=...)` selects the cleaning stages per wire
  format. The `>`-quoted-line drop and the markdown strip are text/plain
  conventions, so they are skipped for `text/html`, where `>`, `*` and `_`
  are literal characters the sender meant to be shown and quoted history
  arrives as `<blockquote>` (already suppressed). Without this, `&gt;`
  decodes to `>` before the quote filter and a chevron line of an HTML body
  is deleted whole, while `2*3=6` becomes `23=6`. The HTML strip and the
  control-character hardening run for every type. Defaults to `"text/plain"`,
  the thorough path, so an unrecognised type is still fully cleaned;
  `parse_email` passes each part's own type.

### Changed

- **BREAKING:** the RFC 8621 `TypedDict` shapes (`JmapEmail`, `EmailAddress`,
  `EmailBodyPart`, `EmailBodyValue`, `EmailHeader`, `Attachment`,
  `JmapEmailExt`) are no longer re-exported from the top-level package;
  import them from `jmap_email.types` instead.
- **BREAKING:** `ParseLimits` → `ParseOptions`, `DEFAULT_PARSE_LIMITS` →
  `DEFAULT_PARSE_OPTIONS`, and the `limits=` keyword on `parse_email` /
  `parse_addresses` → `options=`. The bundle now also carries format policy
  the RFC leaves to the server (preview length), not just resource caps.
  Renamed outright rather than aliased: the keyword only ever took a
  `ParseLimits`, which is gone in the same release, so a `limits=` shim would
  have accepted a call whose argument can no longer be constructed.
- `preview` (RFC 8621 §4.1.4) is now cleaned through `preview_text` to strip
  HTML and markdownish syntax. The HTML strip interrupts itself once it has
  collected a small multiple of the preview's worth of text, so the default
  `preview=True` parse stays cheap on large messages instead of scanning the
  whole body part. The multiple is what lets a body whose text carries heavy
  indentation or markdown still fill the preview to its cap: the cleaning
  stages only shrink the text, so collecting exactly the cap fell short
  (measured 79% of the budget on a pretty-printed newsletter, 50% on
  markdown).
- `preview` is now drawn from the HTML body when present (matching the part
  clients render), falling back to the plain-text body when the HTML yields
  no visible text (e.g. a link-/image-only part) rather than shipping blank.

## [0.1.0] - 2026-06-08

Initial release. Extracted from the
[Messages](https://github.com/suitenumerique/messages) project.

[0.3.1]: https://github.com/suitenumerique/messages/releases/tag/jmap-email-0.3.1
[0.3.0]: https://github.com/suitenumerique/messages/releases/tag/jmap-email-0.3.0
[0.2.0]: https://github.com/suitenumerique/messages/releases/tag/jmap-email-0.2.0
[0.1.0]: https://github.com/suitenumerique/messages/releases/tag/jmap-email-0.1.0
