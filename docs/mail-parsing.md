# Reading mail: what we parse, show and refuse

Every program on a message's way (the spam filter, the antivirus, the app)
reads damaged mail its own way. A payload hides in the gap: a part one
program checks and another shows otherwise. These rules keep what the app
shows within what a spam filter scanned.

## Intent

1. **Parsing.** jmap-email reports every defect it finds, on the message
   and on the part. It declines to read something (leaves a multipart
   unsplit, a body undecoded) where readers may disagree, and hands no
   such content to the app.
2. **Display.** The app shows what a strict RFC reading gives, which every
   reader shares, plus the leniencies a spam filter in front of us scans
   the same way: rspamd 4.3.4 and mail-parser 1.0.6 (exav's parser), our
   references, or any reasonable filter that may sit upstream of us.
   Content outside that is not shown, and the reader is told so.
3. **Display features.** Autolinking, attachment names and extensions,
   previews and the like are held to the same bar: a link or a name shown
   is one the filter checked.
4. **SMTP refusal.** A defect is refused at SMTP time case by case: when it
   does not appear in legitimate mail, or makes the message gravely
   ambiguous.

## Where each rule lives

| Rule | Where |
|------|-------|
| How a leniency is decided, and what is read and shown | [jmap-email README](../src/jmap-email/README.md), "The MIME tree" |
| Every defect reported, and what it changes | jmap-email README, "Project extensions" |
| Defects refused at SMTP time | [SMTP refusal](#smtp-refusal) |
| Defects refused by `/submit/` | [SMTP refusal](#smtp-refusal) |
| A part not shown, a file without extension | frontend `thread-message/renderers/index.ts`, `thread-attachment-list` |
| Autolinking | frontend `thread-message/renderers/linkify.ts` |
| Shown HTML: sanitized nodes, copied into the frame, never parsed again | frontend `thread-message/renderers/text_html.ts`, `thread-message-body.tsx` |
| Links only with a scheme, or to a fragment | frontend `thread-message/renderers/text_html.ts` |
| Images only with consent and through the proxy, no other URL loaded | frontend `thread-message/renderers/text_html.ts`, `css-urls.ts` |
| A Drive attachment list taken out as whole nodes, when it links to the configured Drive | frontend `utils/mail-helper.tsx` |
| Quoted replies found in linear time | frontend `utils/unquote-message/matcher.ts` |
| rspamd made to read as the app reads | [rspamd patches](#rspamd-patches) |
| Checking the app against rspamd | `make rspamd-diff-jmap-email`, [rspamd-diff](../src/jmap-email/tools/rspamd-diff/README.md) |
| Checking the app against mail-parser | `make mailparser-diff-jmap-email`, [mailparser-diff](../src/jmap-email/tools/mailparser-diff/README.md) |

## SMTP refusal

Inbound mail with a defect of `REFUSABLE_DEFECTS`
([`core/mda/refusal.py`](../src/backend/core/mda/refusal.py)) is refused
with `550 5.7.1 Message not RFC 5322 compliant: duplicate headers` (or
`malformed headers`), or `554` past jmap-email's MIME limits. Imported
mail is kept. Other defects are never refused.

A message with more than 1000 header fields, a header value over 100 KiB
or over 1 MB of `Content-*` headers of its own (jmap-email
`max_header_fields`, `max_header_value_bytes` and `max_mime_header_bytes`),
or 2^18 (262 144) header values, the most the antivirus can hold (addresses,
ids and parameters in all, which no real mail reaches), is not parsed at
all: it is refused with `554 5.6.0 Message rejected by delivery agent`, and
an import counts it as unparseable.

`MESSAGES_INBOUND_ACCEPTED_DEFECTS` ([env.md](./env.md)) accepts some of
them. Mail so accepted is mostly shown with less (a multipart without its
parts, for instance) and its sender may show as unverified. The exception
is `FirstHeaderLineIsContinuationDefect`: the sender's first line is
folded into our `Received` header. With `MissingHeaderBodySeparatorDefect`,
the line that is no field is skipped with its folded lines, as rspamd
skips it, and the fields after it are read. dkimpy refuses such a
message, so the native sender checks count none of its DKIM signatures.

`/submit/` refuses all of `REFUSABLE_DEFECTS` whatever the setting, and
also what no composer writes: a Content-Type, Content-Transfer-Encoding or
boundary repeated even with the same value (`mime_header_refusal`), Reply-To
fields that differ (`reply_to_refusal`), white space before a header's
colon (`signing_refusal`).

## rspamd patches

The MPA's rspamd (`src/mpa/rspamd/`) is patched to read as the app does.
A stock rspamd still works, at the costs below.

### Fallback charset

The app reads text that claims UTF-8 (or names no charset) but is not
valid UTF-8 as windows-1252. The MPA's rspamd reads it the same way,
through its `options.fallback_charset` patch, and names that charset in
each `/checkv2` reply.

A stock rspamd guesses the charset of such text instead. Mail still flows,
but the reader may see that text otherwise than rspamd scanned it, and
each worker process logs the error `rspamd fallback_charset is None` once. Set
`options.fallback_charset` to `windows-1252` on a patched one.

### Base64

A base64 body with data after a `=` (mailing lists append their footer
so, encoded apart) is decoded by the app up to that `=`, the rest
dropped: decoders read what follows each their own way. The MPA's rspamd
stops there too through `rspamd-base64-padding.patch`. A stock rspamd
reads on, so it scans bytes the reader does not see, and may glue the
footer to the last line (a link `evil.com` scanned as
`evil.comx.example`). An attachment read so is served as it was read, with
a notice that it may be incomplete (`isTruncated` in the API).

## rspamd settings

Set `options.max_html_len` to at least three times the largest message
accepted (`128M` for 35 MiB). Past it, 10 MB by default, rspamd does not
parse the HTML: it misses a link with a tab in its scheme or a line break in
its host, which a browser opens. The size counts after the conversion to
UTF-8, where a character of one byte can take three, so a message of 6.5 MB
in KOI8-R can exceed the default.
