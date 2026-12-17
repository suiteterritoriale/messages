# rspamd-diff

Checks that what `jmap_email` shows is what rspamd 4.3.3 scanned: each
part's content, text, attachment name, the subject and the From
addresses. Run it before a release and after an rspamd upgrade. It needs
Docker and is not part of the test suite.

- `jmapdiff.lua`: an `rspamadm` command, mounted into the
  `rspamd/rspamd:4.3.3` image, that writes what rspamd parsed as one JSON
  line per message.
- `gen.py`: writes hostile messages (damaged encodings, boundaries, names,
  charsets, subjects, From fields).
- `compare.py`: reads both and reports what jmap_email shows that rspamd
  did not scan (the kinds are listed in its docstring).
- `run.sh MSGDIR`: runs both on the `.eml` files of a directory.

The stock image is built from the commit the MPA builds (`src/mpa/rspamd`),
without its `fallback_charset` patch, so `compare.py` parses with
`fallback_charset=None`.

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

Expected since 0.4.0, among accepted messages: no `LEAF_NOT_SCANNED_*`,
`TEXT_READABLE_UNSEEN`, `TEXT_WORDS_UNSEEN` or `NAME_*`. Expected
otherwise:

- `SUBJECT_LEFT_ENCODED`: encoded words in a charset not read here
  (UTF-7) or giving U+FFFD, kept as written;
- `SUBJECT_DIFFERS`: U+FFFD counted otherwise (one per malformed
  sequence here, one per byte in rspamd), C1 controls shown as `?`;
- `TEXT_DIFFERS_SAME_WORDS`: bytes that are no text, converted otherwise;
- `FROM_NOT_READ`: a quoted local part, which rspamd unquotes.

Anything else is a difference to explain before releasing.
