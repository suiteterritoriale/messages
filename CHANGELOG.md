# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Document STARTTLS for pymta in the self-hosting guide
- `WEB_THREADS` sets the threads of each web process (experimental, 1 by
  default), see `docs/self-hosting.md`
- Support passkey sign-in in the `lst-dsfr` Keycloak theme (off by default)
- Add the `lst-dsfr` login and account theme (Keycloakify, react-dsfr) with
  the ProConnect look. The dev realm keeps the built-in themes.
- `make test-keycloak-theme` runs the Playwright specs of the `lst-dsfr` theme
  against Keycloak alone
- Enable passkeys in the dev realm
- `DJANGO_SECRET_KEY_FALLBACKS` holds the previous values of
  `DJANGO_SECRET_KEY`. Changing that key without it makes the DKIM private
  keys and the secrets of the channels unreadable

  _⚠️ Do not change `DJANGO_SECRET_KEY` while deploying this version, nor go
  back to an older version after changing it: older versions ignore this
  variable, and encrypt again the values they cannot read._
- `python manage.py reencrypt_fields` encrypts these again after a change of
  `DJANGO_SECRET_KEY` or `SALT_KEY`, and tells when the previous key can be
  removed, see `docs/self-hosting.md`
- Display a service message in a banner on top of the app, configured
  from the site configuration in the Django admin
- Warn that an auto-reply is active for the selected mailbox with a banner
  instead of a header icon
- Add `DSFR_THEME_HIDE_LOGOUT_BUTTON`, `DSFR_THEME_TWO_FACTOR_HELP_URL` and
  `DSFR_THEME_FORGOT_PASSWORD_URL` to the `lst-dsfr` theme
- Add `DSFR_THEME_LAGAUFRE_WIDGET_CONFIG` to show the La Suite services button
  in the account console header of the `lst-dsfr` theme
- Apply the calendar replies (iTIP `REPLY`) received by email to the
  organizer's event on the CalDAV server, when `CALDAV_ITIP_REPLY_ENABLED`
  is set (off by default)
- List the recipients refused at RCPT time for lack of a mailbox in a new
  "Refused recipients" tab of the domain admin panel, kept in Redis for
  `MESSAGES_REFUSED_RECIPIENTS_RETENTION_DAYS`, up to
  `MESSAGES_REFUSED_RECIPIENTS_MAX_PER_DOMAIN` (300) per domain. Off by
  default (0 days): it keeps personal data, see `docs/env.md`. The MTA now
  sends the SMTP context (sender, client address, HELO) with each recipient
  check.
- Suggest the contacts and groups of a Contacts instance as recipients, and
  show and add them in the app, when `CONTACTS_BASE_URL` is set (off by
  default). See `docs/contacts.md`
- `inbound_auth: "native"` now evaluates SPF (RFC 7208) and DMARC (RFC 7489)
  locally, so it can flag forged mail without rspamd. SPF can clear a message
  of forgery, but only an aligned DKIM signature verifies it. SPF allows 30 DNS
  lookups like rspamd, instead of the RFC's 10. A trusted ARC sealer's
  `dmarc=pass` overrides the forgery verdict for forwarded mail
- `SPAM_CONFIG["inbound_auth_shadow"]` evaluates a second sender-auth backend
  and logs its verdict next to the primary one, to compare them on real traffic
- `DNS_RESOLVER_BACKEND` selects the system stub resolver (default) or a
  recursive, DNSSEC-validating resolver for mail delivery, sender
  authentication and the DNS check, not for outgoing HTTP requests or IMAP
  imports. `DNS_RESOLVER_CACHE_MAX_TTL`, `DNS_RESOLVER_CACHE_NEGATIVE_TTL` and
  `DNS_RESOLVER_CACHE_FAILURE_TTL` (SERVFAIL and timeouts, 30 s) bound the
  Redis cache used for SPF, DMARC and inbound DKIM key lookups
- `MESSAGES_THREADING_MIN_SENDER_AUTH` (default `unverified`): an inbound
  message marked forged no longer joins an existing thread
- `MTA_OUT_RELAY_TLS_SECURITY_LEVEL` sets the TLS level of the relay leg
  apart from the direct-MX one
- `MESSAGES_DKIM_VERIFY_OUTGOING_REQUIRE_DNSSEC` refuses our own DKIM key when
  its lookup is not DNSSEC-secure (needs `DNS_RESOLVER_BACKEND=recursive`)
- The send toast says when a message reached only some recipients, is still
  being delivered, failed for everyone or was cancelled
- `DNS_RESOLVER_INBOUND_AUTH_BUDGET` bounds the DNS time native inbound auth
  spends on one message
- `MESSAGES_DKIM_RSA_KEY_SIZE` sets the RSA key length of new DKIM keys
  (default 2048)
- `MESSAGES_DKIM_VERIFY_MIN_RSA_KEY_SIZE` sets the minimum RSA key length a
  DKIM signature or ARC seal needs to be trusted (default 1024, 2048
  recommended)
- `manage.py reparse_messages` brings subjects, attachment flags, contact
  names and thread fields up to date with the parser (dry run unless
  `--apply`), and reports what it leaves as is
- Tell when part of a message is not shown because it could not be read as
  the spam filter read it: a banner, a notice in place of the part, and an
  attachment marked not available and not forwarded. The API flags them
  with `isEncodingProblem`. The banner also tells of a text left as an
  attachment for a control character, HTML markup in plain text, or a
  malformed or contradictory `Content-Type`
- Warn about an attachment that may be cut short (base64 data after its
  padding is left out), under its name and when forwarding it. It can still be
  opened. The API flags it with `isTruncated`

### Changed

- Bump keycloak to 26.8.4 and Alpine to 3.25 in the Keycloak image
- The backend is built with the in-tree `src/jmap-email`, no longer the PyPI
  package. If you build `src/backend/Dockerfile` yourself, pass
  `--build-context jmap-email=src/jmap-email`, or the build fails. The
  published images need nothing
- `WEB_CONCURRENCY` sets the number of web processes, still 3 without it.
  ⚠️ Platforms such as Heroku and Scalingo set it from the size of the
  container: set it to 3 before the upgrade to keep the current number
- Keycloak 26.8.2 rejects Admin REST API tokens without the `kc-admin-api`
  client scope: add it as a default scope to the service account client. The
  dev realm adds it to `rest-api`; an existing dev database needs a reset
- The web and task processes use about half the memory: they share the loaded
  application, and the memory of large messages is given back. A `HUP` signal
  to gunicorn no longer loads new code, restart the container instead.
  `docs/self-hosting.md` tells how to run more web processes
- Sentry no longer traces the OpenAI client, which took 50 MB per process.
  Failed AI calls are still reported
- With `MESSAGES_DKIM_VERIFY_OUTGOING`, the outgoing self-check also requires
  the verified signature to come from the sending mailbox's domain: a raw
  MIME submission could carry another domain's valid one. A composed message
  is sent from the mailbox chosen at send time, so its `From` always aligns
- Subjects are compared ignoring any short reply/forward prefix, list tags and
  whitespace when threading, and an all-prefix subject no longer matches
  every other one
- `sent_at` is stamped on the first send attempt only, so retries no longer
  move a message in its thread or restart the manual retry age limit
- The relay leg follows `MTA_OUT_SMTP_TLS_SECURITY_LEVEL` only until
  `MTA_OUT_RELAY_TLS_SECURITY_LEVEL` is set (deprecated, a startup warning
  says so)
- Refuse to send (HTTP 400) when a domain has an active DKIM key that fails to
  sign, instead of sending unsigned
- Native DKIM alignment follows the sender's published `adkim` mode (relaxed
  by default) instead of always requiring an exact domain match
- Verify every DKIM signature of an inbound message whose domain can align
  with `From` (up to 5), not only the topmost one
- The DNS check reads SPF/DKIM/DMARC records with RFC-conformant parsing
- In `rspamd`, `arc` and `authentication-results` modes, a DKIM pass verifies
  the sender only when its signing domain aligns with `From`, and a failing
  extra signature no longer cancels it. ⚠️ In `arc` and
  `authentication-results` modes, the relay must write `header.d=` or
  `header.i=` next to `dkim=pass`: without it, all its mail shows as unverified
- ⚠️ An ARC sealer whose key is not in the DNS makes the chain untrusted at
  once, instead of holding the message for retry. An `arc_verdict: "untrusted"`
  rule with action `drop` then discards it. Timeouts and SERVFAIL still hold
- A DMARC lookup failure shows the message as unverified, in every mode:
  `DMARC_DNSFAIL` (rspamd), `dmarc=temperror` (arc, authentication-results; it
  read as forged before), and a failed `_dmarc` lookup in native mode (an
  aligned DKIM signature verified before). So does a broken DMARC record
  (`DMARC_BAD_POLICY`, `dmarc=permerror`), except in native mode, which reads
  it as `p=none`
- A message delivered after `MESSAGES_INBOUND_DEFERRAL_MAX_AGE` without its
  sender-auth check shows as unverified, next to the processing warning
- An unknown `inbound_auth` mode shows messages as unverified, instead of
  without a warning like verified ones
- Inbound DKIM key lookups go through the shared DNS cache
- DKIM and ARC verification refuse ed25519 keys (RFC 8463), a local policy
  following the December 2026 NSA post-quantum advisory, keys in testing mode
  (`t=y`), keys for another
  service than email and keys excluding `sha256` in `h=`, like an absent key.
  A key listing several services (`s=email:tlsrpt`) is accepted
- An inbound message whose From domain signed it with a valid signature, but
  with an RSA key below `MESSAGES_DKIM_VERIFY_MIN_RSA_KEY_SIZE`, shows a "weak
  key" warning (`postmark["auth"] = "weak"`, native mode) instead of passing.
  ARC seals and our outgoing self-check refuse such a key
- A DKIM key lookup whose DNSSEC validation fails makes the signature
  `temperror` (unverified) instead of `fail`, which could read as forged
- Outgoing DKIM signatures cover every header field except trace fields, and
  also sign the absence of any extra copy, so adding a header breaks them.
  `Sender` and `Resent-*` are signed only as present: mailing lists and
  redirects add them. A message whose signature would list more than 200
  header fields is refused (HTTP 400): our verifier refuses such a signature
- A recipient domain that does not exist, or publishes a null MX (RFC 7505),
  fails at once instead of being retried for days
- A recipient's delivery status that fails to save is tried once more, so a
  transient database error no longer makes the retry task send it again
- The DNS check reports a DMARC record with a lower `pct` or `t=y` as
  insecure, and an SPF record with a tab between terms as incorrect
- Bump Caddy to 2.11.9 in the Keycloak image, the frontend image and the
  Scalingo post-frontend deploy script
- Bump lprobe to v0.2.3 in the frontend image
- Bump Node to 24.24.0, Keycloakify to 11.16.7, ESLint to 10, TypeScript to
  6 and the other npm dependencies in the Keycloak theme
- Bump the Maven dependencies of the bulk-role-membership Keycloak extension
- Bump @gouvfr-lasuite/ui-components to 1.3.0
- PST import (libpff-python 20261030): recipients of sent items, the sender
  sent on behalf of, Exchange, IMCEA and Lotus Notes addresses, ANSI
  codepages, RTF-only bodies and top-level messages. An interrupted import
  restarts from its first message; do not roll back while one runs. See
  `docs/imports-pst.md`
- Use the container IP as Host in the backend healthcheck
- The published `mta-in-py` image is now the distroless build
  (`runtime-distroless-prod`): no shell, and no `EXEC_CMD` / `EXEC_CMD_ONLY`
  modes. Build the `runtime-prod` target of `src/mta-in/Dockerfile` for an
  image with a shell
- pymta: `PYMTA_SMTP_BIND_HOST` takes several addresses, comma-separated.
  `::` is IPv6 only: use `0.0.0.0,::` for both families
- pymta: the image's healthcheck is `python -m pymta.healthcheck`, which waits
  for the server to answer instead of only connecting
- pymta: the RSET, NOOP, VRFY and HELP limits are counted between two accepted
  messages, not over the session. A sender that issues RSET before each
  message was cut at the 21st
- pymta: the unknown recipient that spends `PYMTA_MAX_RCPT_MISSES_PER_SESSION`
  is answered `550`, and the command after it `421`
- pymta: a session whose PROXY header names no client (v2 `LOCAL`, v1
  `UNKNOWN`) has its `MAIL` answered `451`
- pymta: an ESMTP parameter with a hyphen in its name is answered `555`, not
  `501`
- An inbound message whose envelope names one mailbox in two spellings
  (`Bob@` and `bob@`) is delivered to it once
- pymta: a message in flight takes about 1.2 times its size in memory, down
  from 2.2. Its blocks are no longer joined into a second copy, and the image
  sets `MALLOC_MMAP_THRESHOLD_=65536` so that freed blocks go back to the
  system. Size `PYMTA_MAX_CONCURRENT_DATA` with the new factor

### Removed

- `manage.py backfill_thread_snippets`: use
  `reparse_messages --apply --limit 0`
- `manage.py backfill_postmark`, which should have been run after the upgrade
  to 0.9.0. Only messages received before 0.9.0 need it: an instance that
  started on 0.9.0 or later has nothing to do. If it was not run to
  completion, do so before upgrading, or the messages it did not reach lose
  their sender-auth and processing banners. Pass `--before` with the date of
  the upgrade to 0.9.0, and a `--limit` above the default of 10000. It counted
  a message whose blob it could not read (logged `Failed to load blob content`)
  as done: set their `postmark` to NULL and run it again
- The DSFR theme jar `dsfr-2.3.4.jar`. A realm that selected the `DSFR` theme
  must select `lst-dsfr` once after the upgrade
- Automated DNS provisioning (`dns_provision` command, the admin "Provision DNS
  records" button and the Scaleway provider). `DNS_DEFAULT_PROVIDER` and
  `DNS_SCALEWAY_*` now only log a warning. Messages checks DNS, it no longer
  writes it
- The Postfix inbound MTA image `mta-in`: run `mta-in-py`, which reads the
  Postfix image's variables when its `PYMTA_*` ones are unset (see
  `src/mta-in/README.md`). It no longer reads `deploy/env/mta-in.defaults`
  and `deploy/env/mta-in.local`: move what it needs from the latter to
  `deploy/env/mta-in-py.local`. The `make *-mta-in-py` targets are now
  `*-mta-in`

### Fixed

- A header line that is no field (as in some Outlook exports) is skipped as
  rspamd skips it, instead of turning the rest of the message into its body
- Decode subjects and display names whose encoded words hold spaces, as
  some senders write them
- Keep senders and recipients whose display name is longer than 255
  characters, and store a message with a Message-ID longer than a line
  instead of retrying it until abandoned
- An attachment type holding a line break made its download fail
- An inbound or imported message whose date has an offset beyond ±15:59, or
  is outside the years 1-9999 once in UTC, is delivered instead of being
  retried until abandoned #855
- A message date in the future is stored as the delivery time, so it no
  longer pins a thread at the top of the list or keeps later messages marked
  as read. An import uses the date of its topmost `Received:` header instead,
  then the import time. Reply quotes never show a date other than the stored
  one
- The `read_at` and `starred_at` of the flag API are refused when out of range
  and clamped to now (`read_at`: to the thread's last message if later). A
  year-10000 value made the thread fail to load for every mailbox sharing it
- "Mark as read" no longer leaves the latest mail unread when the device clock
  is behind the server's
- A calendar invite with an invalid date no longer breaks the message view;
  an invite that still fails to render is shown as a plain attachment.
  All-day invites, and the last day of a recurring one, show their own days
  west of UTC, not the day before
- Calendar invites showed European times one hour early in the last week of
  October 2026 (fixed in `ts-ics` 2.4.10), and times without a time zone in
  UTC instead of the reader's. An alarm after an attendee no longer hides the
  answer buttons, nor a cancellation when it follows the status
- The calendar conflicts check skips a stored event whose date cannot be
  read instead of failing, and an invite added to the calendar drops dates
  that cannot be read, repeated DTSTART and huge sub-hourly recurrences
- A webhook's `mark_read` now marks the new message read in a thread read
  before
- Splitting a thread whose messages share a date (imports) cuts in display
  order and never moves the first message
- Autoreply weekly intervals refuse `24:00`, which read as `00:00` and made
  the interval cover the whole week; a stored one ends with the day, or
  starts with the next, and the form opens it instead of failing to save
- `compose_email` writes a sub-minute offset in UTC instead of an empty
  `Date:`, and refuses a year before 100, which read back as a two-digit year
- Startup check `core.E007` refuses duration settings over 100 years (e.g.
  `TRASHBIN_CUTOFF_DAYS=999999`), which made the task using them fail
- Silent login and the "empty trash" progress no longer stay stuck when the
  device clock was set back
- The PST import keeps a message whose `Date:` cannot be parsed, dated by the
  MAPI timestamps, then its topmost `Received:`, which also replace a `Date:`
  in the future
- The PST import skips a recipient it cannot read instead of failing the
  whole message
- A plain text message keeps what follows its Drive attachment list (the
  signature, the quote)
- A draft whose text holds the separator of the Drive attachments opens
- The frontend image answers 404 for an asset it does not have, instead of
  `index.html` cached for a year under its URL: during a rolling deploy, it
  could leave a browser with a blank page
- Collapsing the quotes of a message no longer moves the text between two
  of them after both
- Autoreply date ranges are compared as instants, which was wrong in the hour
  repeated when DST ends, and a naive bound no longer fails validation. A
  stored invalid `timezone` falls back to UTC. The auto-replies list shows
  their days in the auto-reply's time zone, not the browser's
- The calendar conflicts API answers `400` to an out-of-range or non-string
  `start` / `end`
- An API key whose `expires_at` cannot be read (anything but a date, absent,
  `null` or `""`) is refused as expired instead of never expiring, and
  `expires_at` is validated on write
- Replies to messages with a long message id (Exchange's) stay in their thread
  in other mail clients
- The end of a long accented subject or display name is no longer lost for some
  readers, nor the text of a sent message holding a control character
- An attachment whose Content-ID holds a space or is too long, or whose type is
  too long, no longer blocks the draft forwarding it, nor makes the PST import
  drop its message
- The IMAP import no longer skips a folder whose name holds a `"`, is sent as a
  literal, or comes unquoted from a server without folder hierarchy. An empty
  message no longer blocks it, and a message no longer gets the flags another
  one receives meanwhile
- An image or a webhook whose URL or redirect is malformed, a malformed widget
  submission and an invalid answer of a CalDAV server are refused instead of
  failing with a server error. So are the update of a draft without its id, the
  EML of a draft, and an upload to a malformed mailbox id
- An invite whose time zone could not be read back is refused when added to a
  calendar, instead of being stored and failing at each later answer
- A thread comment can no longer reference a message of another thread
- The submit API refuses a recipient address too long to store, instead of
  accepting the message without that recipient
- A DKIM key or a channel saved while `SALT_KEY` or `DJANGO_SECRET_KEY` was
  wrong was encrypted twice, and stayed unreadable with the right key. An
  error is now logged when a value cannot be decrypted, and a blocking webhook
  whose secret is unreadable holds the messages instead of being skipped
- Archived threads no longer stay at the top of "All messages" with the Starred
  filter: threads are sorted by the date shown
- Creating or updating a label ignores the threads its mailbox has no access to
- With web threads (off by default), a channel could be read with its secrets
  still encrypted, and saved so
- Migration `0042` clamps the dates already stored to the range above

  _⚠️ Run `search_reindex --all --from-date <day before the upgrade>` after
  the upgrade: the threads it changes are marked as updated._

### Security

- Read every address field with the strict jmap-email parser: a display
  name never becomes an address, and a message without exactly one From
  address is never shown as verified (RFC 9989 §11.5)
- The PST import takes addresses only from transport headers and MAPI
  address properties, never from a display name, and decompresses RTF
  bodies itself (libpff could return memory it never wrote)
- Never show a contact name holding an "@", in the app or in push
  notifications: the address is shown instead
- Refuse inbound and submitted mail that rspamd or dkimpy may read otherwise
  than the app (repeated once-only headers, a malformed header section or
  From, ambiguous multiparts...). Imported mail is kept.
  `MESSAGES_INBOUND_ACCEPTED_DEFECTS` accepts some of them inbound. See
  `docs/mail-parsing.md`
- Refuse a message with over 1 MB of `Content-*` headers: 10 MB of them took
  over 10 s and 1.5 GB to parse. Nested forwarded messages no longer each
  keep a copy of the message in memory
- A message with much repeated white space no longer takes minutes to verify
  or sign (DKIM, ARC), nor one repeating a `Content-Type` parameter or a long
  `Reply-To` to parse
- A crafted Drive attachment list, `srcset`, viewport height, text, quote
  header or calendar invite in a message no longer freezes the browser tab. The
  headers of quoted replies are found in linear time, no longer with regular
  expressions
- A calendar invite whose time zone or recurrence rule never ends no longer
  ties up a worker, and its time zones no longer apply to the next calendars
  the worker reads
- A receiving mail server answering without end, or a byte at a time, no longer
  exhausts the memory of the worker delivering to it, nor holds it. At most 5 MX
  hosts of a domain are tried in one attempt
- The size of what a CalDAV server or a push endpoint answers is bounded, and a
  webhook receiver sending its answer slowly no longer outlasts the 30 s limit
- The timeouts of webhooks, Web Push, the image proxy and CalDAV limit the whole
  exchange, redirects included: a server sending a byte at a time no longer
  holds a worker. Redis, S3 and Keycloak that do not answer no longer do either
- A message with thousands of recipients no longer holds a worker for minutes in
  each mailbox it reaches, nor freezes the browser when opened or on "Reply all".
  One with hundreds of invites shows the first 10 as cards, not each of them
  with a conflict check in every calendar
- An import whose file is replaced by a smaller one meanwhile stops, instead of
  holding a worker without end. A hostile IMAP server can no longer hold one for
  minutes with a single line, nor TXT records full of spaces slow down the DNS
  check of a domain
- A message of a PST archive naming `punycode` as its charset no longer stalls
  the import, nor does a draft with many unclosed images its sending
- Remote images load only after consent and through the image proxy, whatever
  names them (CSS, SVG, `background`...), in the mobile app and in print too
- A Drive attachment card is shown only for links to the configured Drive
- The name, photo and card of a contact are not shown for a sender that is
  forged, unverified or signed with a weak key
- A file whose name has no extension downloads as
  `application/octet-stream`, and the app warns about it
- A spam or forged message no longer names the contacts it creates, its sender
  or its recipients
- The message frame and its print show the nodes DOMPurify checked, never
  their HTML parsed again. A printed message can no longer hide or cover the
  From, To and Subject above it
- A link with no scheme or slashes (`//host`, a path, `https:host`), or
  written so that rspamd reads no host or another (an empty port, an empty
  user name, a `'` in the host...) is shown as text. A URL written as text
  becomes a link only when rspamd extracts it with the same host: not with a
  non-ASCII host, an `_` or a user name, nor followed by a no-break space, `»`
  or `>`. The links of a calendar invite follow the same rule. A Drive
  attachment list is taken out of a message as whole nodes, never joining the
  text or the link around it
- `X-StMsg-*` headers in stored messages are no longer read, nor removed
  from received mail: verdicts come from `postmark` only, and the widget's
  Referer moves there. Stop the
  previous version's workers, and once nothing queued before the upgrade
  is left, run `reparse_messages --apply --limit 0`
- Read headers written with white space before the colon (`Subject : x`):
  the app ended the headers there
- Show only what rspamd 4.3.4 scanned: a part, name, charset or link
  readers may read otherwise is shown as an unnamed attachment, or not at
  all. Subjects and display names are on one line, without bidi controls.
  `reparse_messages --apply --limit 0` applies this to stored mail, the
  subjects of sent mail aside. See `docs/mail-parsing.md`
- The MPA image builds rspamd 4.3.4, patched to read invalid UTF-8 and
  base64 as the app does. A stock rspamd still works: see
  `docs/mail-parsing.md`. Use 4.3.4 or later: a message in ISO-2022-CN
  can crash older ones (ICU-23165). Set `options.max_html_len` in its
  configuration: by default, rspamd misses links of a very large HTML body
- Keycloak 26.8.2 fixes more than 30 CVEs, among them CVE-2026-117691 (SAML
  redirect binding signature bypass) and CVE-2026-107889 (stored XSS on the
  login page)
- Keycloak 26.8.3 fixes CVE-2026-109082, CVE-2026-112206, CVE-2026-114461,
  CVE-2026-116468, CVE-2026-116470, CVE-2026-118030, CVE-2026-127227,
  CVE-2026-133222, CVE-2026-133227, CVE-2026-133431, CVE-2026-133434 and
  CVE-2026-135100
- Keycloak 26.8.4 fixes CVE-2026-118425 (redirect URI allowlist bypass),
  CVE-2026-125652, CVE-2026-133220, CVE-2026-133221, CVE-2026-133224,
  CVE-2026-133225, CVE-2026-133228, CVE-2026-133536, CVE-2026-133537,
  CVE-2026-135768, CVE-2026-136703, CVE-2026-137602, CVE-2026-143801,
  CVE-2026-144906 and CVE-2026-148842, and three Undertow CVEs
  (CVE-2026-28367, CVE-2026-28368 and CVE-2026-28369)
- Caddy 2.11.9 carries go-jose 4.1.6, which closes GHSA-mgcc-cww5-fp2q; the
  2.11.7 release binary shipped the affected 4.1.5. The FastCGI fixes of
  2.11.8 and 2.11.9 do not apply: neither proxy runs PHP
- lprobe v0.2.3 is built with Go 1.27.3, golang.org/x/net 0.62.0, grpc 1.85.0
  and go-jose 4.1.9. They close GO-2026-6604, GO-2026-6612,
  GHSA-vp52-pcj8-j9qc, GHSA-2v4p-qf9q-27wj and GHSA-mgcc-cww5-fp2q, which
  v0.2.0 carried
- Add recursive-resolver 0.3.0 (fixes DNSSEC validation bypasses of earlier
  versions) and bump dnspython to 2.9.2 (CVE-2026-128089)
- The Keycloak image removes `emSign ECC Root CA - G3` from the Java trust
  store after the eMudhra intermediate CA compromise of October 2026. The
  Comodo `AAA Certificate Services` root is already absent from the base image
- pymta issues no TLS session tickets: their key lived as long as the process,
  and with it a recorded TLS 1.2 session could be decrypted
- pymta: while message slots are scarce, the minimum data rate is measured
  over each 10 s. A peer that sent 150 kB at once could then hold its slot,
  silent, for the whole `PYMTA_DATA_TIMEOUT`
- pymta: `PYMTA_MAX_RCPT_MISSES_PER_SOURCE` (100 per ten minutes, 0 = off)
  bounds how many unknown recipients one source may probe across its
  sessions. Over it, the source is answered `421` at connect until its ten
  minutes end
- pymta refuses Unicode format characters in envelope addresses (bidi
  overrides, zero-width space, BOM, soft hyphen), which only change how an
  address is displayed. The zero-width joiner and non-joiner stay accepted
- A message composed in a mailbox the user can only edit, then sent from
  another mailbox of the same domain, now goes out from the sending mailbox
  instead of keeping the draft's From
- Native DKIM verification ignores signatures whose `h=` does not sign
  `From`, whose `l=` does not cover the whole body or that use `rsa-sha1`, and
  refuses oversized keys
- A message with several `From` header fields is never shown as verified: the
  UI showed the first one while a DKIM signature could cover another
- DKIM-Signature and ARC headers over 8 KB, or with more than 200 `h=`
  entries, are refused before dkimpy checks them: its regexes are quadratic
  and one header could hold a worker for minutes
- A forged message can no longer escape the "forged" verdict with junk DKIM
  signatures: a selector that cannot form a DNS name is a `fail`, and
  From-domain signatures past the cap of 5 are `permerror`, both instead of
  `temperror`. An aligned SPF `permerror` is a DMARC fail, not undecided
  (RFC 7489 6.6.2): the void-lookup limit depends on the client IP
- An ARC chain of more than 4 hops can be trusted: each key is looked up once,
  still at most 8 per message, and the body is hashed once
- A printed plain text message keeps its line breaks
- A plain text message made of one long run of digits or Arabic letters no
  longer freezes the browser tab
- ARC trust is decided on the outermost `ARC-Seal` `d=`, which must equal the
  `ARC-Message-Signature` `d=`. A valid AMS from a trusted sealer under
  someone else's seal no longer lets a rewritten `ARC-Authentication-Results`
  cancel the forged verdict
- `Authentication-Results` comments are scrubbed with nesting and escaped
  parentheses, so text after an inner comment is no longer read as a result
- A DKIM signature dkimpy fails on with an unexpected error (`i=` equal to
  `d=`, a `t=` of thousands of digits) is `permerror`, not `temperror`: a
  junk signature no longer turns a forged message into an unverified one
- A message holding a CR not followed by LF has no DKIM signature or ARC
  chain counted: dkimpy and the parser that displays it would read different
  headers, which let a valid signature cover a hidden `From`
- A message repeating a header field that may occur once (`Subject`,
  `Content-Type`, `Reply-To`, ...) is never shown as verified, as for `From`
- ARC sealer keys get the DKIM key size cap, and both refuse an RSA public
  exponent over 256 bits: a sender-chosen key could hold a worker for
  minutes of pure-Python RSA


## [0.10.0] - 2026-09-29

### Added

- Compose messages in floating windows: several drafts side by side,
  minimized or full-screen, restored after a reload and synced across tabs
- Mobile UI for the native apps: bottom navigation bar, swipe actions on
  threads, pull-to-refresh, drawer, formatting toolbar above the keyboard,
  haptics
- Publish mobile OTA bundles from Scalingo deploys
- Persist the last active mailbox and select it on the next visit
- Clean snippet of the latest message in the thread list
  (`FEATURE_THREAD_SNIPPET`, after `backfill_thread_snippets`) and on folded
  messages
- Allow domain admins to export mailboxes #789
- Provisioning endpoint listing the DNS records of all domains #780
- ARC relay trust: `arc` inbound_auth mode and `arc_verdict` spam rule #763
- Support internationalized email addresses (IDNA domains, ASCII-folded
  local parts) #785
- Keep Gmail labels, Thunderbird read/starred flags and
  sent/archived/spam/trashed states through MBOX export and import
- Setup guides for the authentication provider and the identity provider
- IP allowlist for the Django admin URL in the frontend Caddy proxy
- Smoke test for the frontend production image (make test-front-distroless)
- IP allowlist for the Keycloak admin console and master realm in the Keycloak image (Caddy) #793
- Smoke test for the Keycloak production image (make test-keycloak-image) #793

### Changed

- Migrate the frontend from Cunningham to the `@gouvfr-lasuite/ui-components`
  and `@gouvfr-lasuite/ui-tokens` packages
- Upgrade Capacitor to 8.5 and adopt the iOS UIScene life cycle
- Upgrade jmap-email to 0.3.0: an unparseable inbound message is abandoned
  instead of retried, a compose error on send returns a 400, a stored message
  the parser now refuses is flagged unreadable
- Force-lowercase mailbox addresses #785
- Route mailbox export tasks to the imports queue #805
- Redirect to the inbox when switching mailbox
- Thread a reply by its In-Reply-To even when its subject was rewritten #765
- Exclude spam and trashed messages from folder stats by default
- Stop fetching stats for the Sent folder
- Page titles follow "Mailbox - Folder - App name"
- Harden pymta with new settings and limits, and improve its env vars,
  documentation and logging #777 #783
- Bump keycloak to 26.7.4 and Alpine to 3.24 in the Keycloak image #776 #784 #798
- Bump Caddy to 2.11.4 and lprobe to v0.2.0 in the frontend image
- Keycloak image: Keycloak listens on 127.0.0.1:8081, Caddy serves port 8080
- Keycloak image: proxy headers are fixed to xforwarded from Caddy, which sends X-Forwarded-Proto https

### Removed

- The mta-out service: relay mode now needs an external `MTA_OUT_RELAY_HOST` #785
- Scalingo buildpack for Keycloak (src/keycloak/buildpack, Procfile, system.properties)

### Fixed

- Fix a draft update / send race that could re-send an already delivered
  email, and keep the autosave out of the send window
- Add the channel to messages sent through the submit API #794
- Accept more valid SPF records by implementing the full RFC #782
- Ignore whitespace in DKIM keys in the DNS check #778
- Select IMAP folders whose unquoted name carried extra spaces, and stop
  retrying unselectable folders
- Give nameless attachments the same name in the UI, downloads and drafts
- Keep only BlockNote-supported colors in pasted content, drop unsupported
  blocks and embed external images again
- Resize the mail iframe with a resize observer (Safari, width changes,
  lazy-loaded images)
- Stretch the thread sender on a narrow thread panel
- Fix file uploads outside a secure context (`crypto.randomUUID` fallback)
- Fallback for avatar colors on browsers without `color-mix()` support
- Mobile: send mutations through CapacitorHttp with an explicit Origin so
  an HTTPS backend's CSRF check accepts them
- Grant view-realm to the Keycloak service account, needed by the 2FA toggle
- Run make test-keycloak against a freshly imported Keycloak realm
- List only assignable users and current assignees in the quick assign picker

### Security

- Turn the direct access grant off on the Keycloak rest-api client
- Deny API actions that don't declare an access check by default
- Check mailbox access for mailbox_id on message list and thread search
- Rate-limit the image proxy, restrict it to ports 80 and 443 and mark its
  responses private
- SSRF-check per-domain relays (internal ones need SSRF_ALLOWED_HOSTS)
- Validate the MailDomain custom_settings schema
- Restrict IMAP import ports (MESSAGES_IMPORT_IMAP_ALLOWED_PORTS)
- Use only the Referer hostname in widget message subjects
- Scope the DNS check endpoint through the admin queryset
- Refuse MTA requests with a 401 instead of a 500 when `MDA_API_SECRET` is
  unset
- Scope the flag endpoint draft cascade to editable messages and suspend
  personal API keys of deactivated users #804
- Harden email parsing against hostile mail (forged sender, smuggled
  recipients, quadratic regexes) through jmap-email 0.3.0, and bound the
  reply-unquoting regexes

## [0.9.0] - 2026-07-22

### Added

- Push notification system for iOS, Android and Web
- Bootstrap Capacitor mobile apps (iOS/Android) sharing the existing SPA
- Self-hosted OTA update chain for mobile apps
- Mobile OIDC session handoff via a one-time token on an allowlisted deep link
- Inbound webhooks and message postmarks
- Host allowlist to bypass SSRF checks on internal networks
- Detect raw text links in HTML bodies and warn the user before redirect #744
- Support a `next` param at login to restore the requested route after auth
- Display unread count in the mailbox dropdown #738
- Add `X-Mailer` header on outbound messages
- Cache-busting source version in build
- Full documentation on spam processing

### Changed

- Rewrite MTA-in in pure Python to remove the Postfix dependency #692
- Refactor imports: retries, continuous mode, direct-to-offload storage,
  cancellation and a list UI in the settings modal #742
- Serve frontend configuration from the backend #734
- Deliver the CSRF token via the session instead of a cookie
- Generate message-id with the builtin `email.utils.make_msgid` #730
- Set up browserslist and Vite legacy plugin to support Chrome >= 109 #741 #750
- Reset search when switching mailbox #743
- Clearer message on the no-mailbox view
- Explicit feedback when a user is authenticated on the IdP but has no account
- Improve `make bootstrap` setup time and overall DevX
- Bump `django-lasuite` to 0.0.27
- Upgrade Keycloak theme to 2.3.4 #732

### Removed

- Remove the `TESTDOMAIN` feature, superseded by autojoin domains
- Remove the `react-email` component from outbound message rendering

### Fixed

- Fix relay block indentation breaking SASL auth in MTA out #733
- Fix Outlook Web handler in the unquote logic #754
- Fix premature line wrapping in the composer on Safari 26 #735 #740
- Fix line break in the composer on Chrome for Android #725
- Set an attachment name fallback
- Fix hardcoded `lang=en` that might trigger auto-translate
- Improve re-processing of inbound messages from the admin
- Save the origin IP across STARTTLS restarts (pymta)

### Security

- Bump keycloak to 26.6.4 (CERTFR-2026-AVI-0815) #729

## [0.8.0] - 2026-06-18

### Added

- Allow permanently deleting drafts and improve draft edition
- Allow passwordless mailbox creation when identity sync is off #707
- Gather mailbox settings into a dialog
- Translate template placeholder and add `user_name` builtin variable
- Report selfcheck status to Sentry crons #694

### Changed

- Drop Next.js for Vite + TanStack Router #675
- Move email parser & composer to new `jmap-email` library #700
- Add PyPI release scripts for `jmap-email`
- Use `LaGaufreV2` component
- Improve thread navigation a11y and multiselect UX #708
- Refine mailbox dropdown menu #705
- New homepage illustration #702
- Internationalize missing strings
- Wrap autoreply date column
- Bump `dompurify` to 3.4.11
- Bump `django-lasuite` to 0.0.26 #689

### Fixed

- Fix composer issues
- Add `To` header to outbound mails missing one #712
- Manage message/delivery-status attachments at compose
- Persist mailbox name when contact is missing
- Fix order and default calendar selection when RSVPing #699
- Fix display of recurring events with exceptions #686
- Fix opportunistic TLS against MXes with mismatched certs #687
- Fix mbox detection as `text/html` with some libmagic versions #696
- Complete PST email folder prefixes list
- Fix milter socket permission race on startup #693

### Security

- Add some defense-in-depth bits #706
- Harden SMTP connection & proxies config
- Harden inbound email parsing #695

## [0.7.0] - 2026-05-28

### Added

- Attachments preview #676
- Add link to a CalDAV instance to accept events directly #584

### Changed

- Improve sending experience #681
- Remove deprecated model fields from tiered storage migration #678

### Fixed

- Unmount thread view immediately on unselect thread #680
- Prevent refetch thread messages on draft deletion #682

## [0.6.0] - 2026-05-20

### Added

- Add thread assignation feature #645
- Add mention notifications via UserEvent #621
- Allow sending internal messages through ThreadEvent #566
- Add thread deep linking #664
- Add label assignment with archive and bulk label widget
- Enable inviting users that haven't logged in yet #644
- Add configurable inbound auth backends #636
- Add encryption, custom scopes, levels and auditing on channels #599
- Add recursive SPF check and optional send-time validation #625
- Add tiered storage and refactor blobs/attachments
- Add mandatory TOTP field and search field in admin #667
- Add silent login support
- Make panel sections resizable
- Add read/unread action on thread action bar #659
- Add lprobe healthchecks and checksum verification for lprobe + Caddy #600

### Changed

- Improve message composer
- Switch back to Python's stdlib for email composition
- Put split thread feature behind a feature flag #624
- Show tooltip to confirm mailbox refresh
- Disable application menu when no option is available
- Focus `to` field on forward
- Align send button on the left
- Upgrade Cunningham and ui-kit
- Localize attachment separator
- Force default language on frontend #647
- Add DNS propagation delay info #654
- Allow specifying a channel id for the home feedback widget #655
- Support legacy and new widget attribute #650
- Update widget logic to latest version #649
- Refactor thread query cache management #642
- Allow reindexing from a given date
- Defer indexation tasks for better throughput
- Improve `search_reindex` bulk payload
- Move imports and reindex worker queues to dedicated containers #643
- Bump Keycloak to 26.6.1 #637

### Fixed

- Improve PST import logic
- Allow thread editor to destroy thread accesses #668
- Enforce full edit rights on thread mutations
- Fix race condition in last-editor deletion guard
- Fix thread panel header with nested label #658
- Fix label popup stacking with create-label modal #635
- Fix email parsing edge cases with UTF-8 in flanker #656
- Fix threads ordering #617
- Fix double request and flickering on search #596
- Handle non-serializable Celery task errors and stop infinite polling #633
- Quote error field and log SOCKS proxy in outbound delivery #626
- Do not mark thread as read when sending autoreply #594

### Security

- Stop flagging inbound `From=To` mails as `is_sender` #652
- Force including special characters in generated passwords #640
- Factorize SSRF code and allow redirects in image proxy #631

## [0.5.0] - 2026-03-16

### Added

- Add autoreply feature with scheduling support #569
- Add an action to split a thread from a message #561
- Add starred/important thread feature scoped per mailbox #581
- Add unread and starred filters in thread panel #581
- Add better filtering and granularity for usage metrics
- Expose `oidc_autojoin` and `identity_sync` flags in provisioning API

### Changed

- Customize thread panel bulk actions according to selection state
- Rename usage API params to be more generic #589
- Remove per-message starred in favor of thread-level starred #588

  _⚠️ This migration requires a search reindex to be run after the upgrade._

- Use `url_permalink` from Drive and limit requests to Drive resource server #587

### Fixed

- Make DNS checking more resilient
- Remove `mailbox.id` from metrics

### Security

- Prevent XSS and URL redirect in shallow navigation

## [0.4.0] - 2026-03-05

### Added

- Store thread read state per thread access #575

  _⚠️ This migration requires a search reindex to be run after the upgrade._

- Store and display the user who sent a message #574
- Display selected threads count in right panel #576
- Add skip navigation link for keyboard users #573
- Add DeployCenter backend for syncing maildomain admins #572
- Add management command to print all users of the instance

### Changed

- Bump keycloak to 26.5.4 #571
- Add migrations-check Makefile command

### Fixed

- Preserve scroll position across renders #578
- Convert newlines to `<br>` in styled text #577
- Scope labels and user_role to the requested mailbox

## [0.3.0] - 2026-02-24

### Added

- Add configurable help center button in header #537
- Add outbound message recipients throttling #506
- Add webhook and logging for selfchecks, replacing pushgateway #550
- Add mailbox export in mbox format with labels #553
- Add PST import support and streaming for mbox #544
- Add denylist for personal mailbox prefixes #540
- Add multi-column layout block for signature editor #551
- Add celery task events for worker monitoring #549
- Add image block in template, signature and message composers
- Add storage usage metrics API endpoint #538
- Add conditional outbox folder
- Add stronger DNS checks with configurable records #522
- Add print button in messages context menu #518
- Add autofocus option to message, template and signature composers
- Add arm64 platform support for Docker image builds #554

### Changed

- **❗ BREAKING**: Update the Drive third party api logic to comply with the new Drive logic. Messages now interops with [Drive >= 0.13.0](https://github.com/suitenumerique/drive/releases/tag/v0.13.0)
- Replace queue-based save/send orchestration with async promise ref
- Use display_name for labels and auto-unfold active parents #547
- Optimize MessageTemplate serialization and body handling #545
- Defer HTML/text body export to send/save time
- Add composer tools (text color, side menu and drag block handle)
- Improve outbox wording #539
- Replace nginx with Caddy for frontend reverse proxy and Scalingo deployment #556
- Replace MinIO with RustFS for object storage in development #556
- Migrate Python packaging from Poetry to uv #556
- Standardize and rename Makefile targets #556
- Upgrade Python to 3.14 #556
- Remove Django i18n and backend translation catalogs #556

### Fixed

- Delete orphan attachments when removed from draft #532
- Fix cursor position when clicking in combobox input #534
- Close left panel when clicking active folder on mobile
- Close thread after send only if needed

### Security

- Prevent IDOR on ThreadAccess thread and mailbox fields #557
- Add defense in-depth for XSS vulnerabilities #520

## [0.2.0] - 2026-02-03

### Added

- Display calendar invites in messages #481
- Add integrations view in mailbox settings #488
- Allow to retry send Message in Django Admin and filter Message by delivery status #499
- When forwarding a message, the attachments are added to the draft as new attachments #485
- Add InboundMessage admin view #505
- Add `worker.py` command and improve task routing on queues #504

### Changed

- Add loading state to the refresh button #511
- Refactor permissions code for viewsets #503

### Fixed

- Strip NUL bytes from email content #524
- Raise new "DUPLICATE" error when there are 2 SPF records #521
- Fix memory leak with large mbox file import #516
- Fix env var still overriding the Celery default
- Add default "invitation.ics" name for invite downloads
- Make celery app name explicit to fix potential $APP override
- Fix a few edge cases in email parser #507
- Fix duplicate recipient creation errors #496
- Fix SSL error and improve authentication failure #495

## [0.1.1] - 2026-01-22

### Fixed

- Now `DJANGO_ADMIN_URL` must not end with `/`.

## [0.1.0] - 2026-01-20

### Added

- Allow to save an attachment into Drive workspace #408
- Add a SPAM folder in mailbox panel
- Allow to search for spam messages
- Add `is_trashed` flag to thread model
- Add to select multiple threads in thread panel
- Add image proxy endpoint to display external images in messages
- Add `to_exact` modifier to search query
- Allow to toggle spam status of a thread

### Changed

- Configure Drive App Name through environment variable (DRIVE_APP_NAME)
- Inherit OIDC Authentication backend from django-lasuite #408
- Exclude `is_trashed` and `is_spam` threads from search results by default
- `to` search modifier now looks for messages where recipient fields (to, cc, bcc) contain the given email address.

[unreleased]: https://github.com/suitenumerique/messages/compare/v0.10.0...main
[0.10.0]: https://github.com/suitenumerique/messages/compare/v0.9.0...v0.10.0
[0.9.0]: https://github.com/suitenumerique/messages/compare/v0.8.0...v0.9.0
[0.8.0]: https://github.com/suitenumerique/messages/compare/v0.7.0...v0.8.0
[0.7.0]: https://github.com/suitenumerique/messages/compare/v0.6.0...v0.7.0
[0.6.0]: https://github.com/suitenumerique/messages/compare/v0.5.0...v0.6.0
[0.5.0]: https://github.com/suitenumerique/messages/compare/v0.4.0...v0.5.0
[0.4.0]: https://github.com/suitenumerique/messages/compare/v0.3.0...v0.4.0
[0.3.0]: https://github.com/suitenumerique/messages/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/suitenumerique/messages/releases/v0.2.0
[0.1.1]: https://github.com/suitenumerique/messages/releases/v0.1.1
[0.1.0]: https://github.com/suitenumerique/messages/releases/v0.1.0
