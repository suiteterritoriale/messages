# mailparser-diff

Checks that what `jmap_email` shows is what mail-parser 1.0.6 (Stalwart's
Rust parser, which exav scans mail with) read: each part's content and
text. It writes what mail-parser parsed in the form `jmapdiff.lua` writes
for rspamd, and `../rspamd-diff/compare.py` reads it. It needs Rust and is
not part of the test suite.

```bash
PYTHON=path/to/venv/bin/python ./run.sh MSGDIR
# or, from the repository root:
make mailparser-diff-jmap-email MSGDIR=/tmp/hostile PYTHON=path/to/venv/bin/python
```

The messages are those of rspamd-diff (its README): the SpamAssassin
public corpus, `gen.py`'s hostile messages.

## Reading the result

exav scans the bytes of parts only, so the kinds that count are the
`LEAF_*` and `TEXT_*` ones. Expected, among accepted messages:

- `LEAF_SCANNED_WITH_MORE`, `TEXT_SCANNED_WITH_MORE`: base64 with data
  after its first `=`, which mail-parser decodes on: what is shown begins
  what it scanned;
- `LEAF_TRAILING_BLANKS_DIFFER`: quoted-printable whose lines mail-parser
  reads without the blanks that end them (RFC 2045 §6.7);
- `TEXT_DIFFERS_SAME_WORDS`: bytes that are no text, converted otherwise;
- `TEXT_WORDS_UNSEEN`: text in a multi-byte charset (ISO-2022-JP for one),
  which mail-parser reads as UTF-8 without its `full_encoding` feature,
  as exav builds it: it scanned the bytes we decode.

Header kinds (`SUBJECT_*`, `FROM_NOT_READ`, `NAME_*`) are rspamd's to
check: mail-parser decodes UTF-7 and invalid encoded words, keeps
controls, and reads no address with comments inside it.

Anything else is a difference to explain before releasing.
