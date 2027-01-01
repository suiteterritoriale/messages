# rspamd-diff

Checks that what `jmap_email` shows is what rspamd 4.3.4 scanned: each
part's content, text, attachment name, the subject and the From
addresses. Run it before a release and after an rspamd upgrade. It needs
Docker and is not part of the test suite.

- `jmapdiff.lua`: an `rspamadm` command, mounted into the
  `rspamd/rspamd:4.3.4` image, that writes what rspamd parsed as one JSON
  line per message.
- `gen.py`: writes hostile messages (damaged encodings, boundaries,
  parameters, names, charsets, subjects, From fields, too many headers).
- `compare.py`: reads both and reports what jmap_email shows that rspamd
  did not scan (the kinds are listed in its docstring).
- `run.sh MSGDIR`: runs both on the `.eml` files of a directory.

The stock image is built from the commit the MPA builds (`src/mpa/rspamd`),
without its patches, so `compare.py` parses with `fallback_charset=None`
and counts base64 with data after its first `=` apart.

To compare with the rspamd of the MPA, as production runs it, build
`src/mpa/rspamd` and name the image: `MPA_IMAGE=my-mpa ./run.sh MSGDIR`.
`compare.py` then parses with the defaults, and `mpa.conf` gives rspamd the
options of the MPA that change how a message is read.

## Hostile messages

```bash
python gen.py /tmp/hostile 10000 7
PYTHON=path/to/venv/bin/python ./run.sh /tmp/hostile
# or, from the repository root:
make rspamd-diff-jmap-email MSGDIR=/tmp/hostile PYTHON=path/to/venv/bin/python
```

## Real mail

The SpamAssassin public corpus (`easy_ham`, `easy_ham_2`, `hard_ham`,
`spam_2`, from <https://spamassassin.apache.org/old/publiccorpus/>), one
message per file, renamed to `.eml`. It is not kept in the repository.

## Reading the result

Expected since 0.4.0, among accepted messages: no `LEAF_NOT_SCANNED_*`
but `LEAF_NOT_SCANNED_BASE64_AFTER_PADDING` (the stock image, which also
gives `LEAF_NOT_SCANNED_OPAQUE` and `NAME_ON_OTHER_CONTENT` on parts with
data after padding: check each has `Base64DataAfterPaddingDefect`), no
`FROM_NO_DMARC`, `TEXT_READABLE_UNSEEN`, `TEXT_WORDS_UNSEEN`,
`TEXT_READ_AS_HTML`, `PART_LIMIT` or `NAME_*`. Expected otherwise:

- `TEXT_SCANNED_WITH_MORE`: text rspamd read starts with ours, as with
  base64 decoded past its first `=`;

- `SUBJECT_LEFT_ENCODED`: encoded words in a charset not read here
  (UTF-7) or giving U+FFFD, kept as written;
- `SUBJECT_DIFFERS`: U+FFFD counted otherwise (one per malformed
  sequence here, one per byte in rspamd), C1 controls shown as `?`;
- `TEXT_DIFFERS_SAME_WORDS`: bytes that are no text, converted otherwise;
- `FROM_NOT_READ`, `REPLY_TO_DIFFERS`: a quoted local part, which rspamd
  unquotes;
- `URL_HOST_UNSEEN`: an approximation of what the frontend links, so
  some hits are noise (Java stack traces, percent-encoded hosts). Others
  are URLs rspamd does not extract, such as one followed by `<` or `>` in
  plain text: look at each.

`run.sh` runs rspamd as the caller, so it reads files only the caller may
read. A file rspamd could not load or process is counted as
`rspamd error`.

Anything else is a difference to explain before releasing.
