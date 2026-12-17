"""Compare what jmap_email shows with what rspamd scanned.

Usage: python compare.py RSPAMD.jsonl MSGDIR

RSPAMD.jsonl holds one line per message of MSGDIR, written by
``rspamadm jmapdiff`` (jmapdiff.lua). Reports, per kind, how many messages
show something rspamd did not scan:

- LEAF_NOT_SCANNED_*: a part's content (text, or served for download) that
  is the content of no rspamd part;
- TEXT_READABLE_UNSEEN / TEXT_WORDS_UNSEEN: text shown with words rspamd's
  text parts do not hold (readable: words of gen.py's bodies);
  TEXT_DIFFERS_SAME_WORDS: the same words, written otherwise;
- NAME_EXT_UNSEEN / NAME_ON_OTHER_CONTENT: an attachment name whose
  extension rspamd did not check, or checked on another part;
- SUBJECT_LEFT_ENCODED / SUBJECT_DIFFERS, FROM_NOT_READ.

A message the backend refuses (``core/mda/refusal.py``) is counted apart.
The stock rspamd image has no fallback_charset patch (src/mpa/rspamd), so
text is read with ``fallback_charset=None``.
"""

import base64
import collections
import hashlib
import json
import logging
import re
import sys
import unicodedata

from jmap_email import (
    ParseOptions,
    dispositions,
    parse_email,
    parser,
    repeated_once_only_headers,
)

OPTIONS = ParseOptions(fallback_charset=None)
# The defects core.mda.refusal.header_refusal refuses inbound mail for.
REFUSED = {
    "FirstHeaderLineIsContinuationDefect",
    "MissingHeaderBodySeparatorDefect",
    "LoneCarriageReturnInHeaderDefect",
    "NoBoundaryInMultipartDefect",
    "EncodedWordInBoundaryDefect",
    "Rfc2231BoundaryDefect",
    "InvalidBoundaryDefect",
    "AmbiguousDelimiterDefect",
    "NulInHeaderDefect",
    "ConflictingAttachmentExtensionDefect",
    "MalformedFromAddressDefect",
    "MultipleFromAddressesDefect",
    "ConflictingContentTypeDefect",
    "ConflictingTransferEncodingDefect",
    "ConflictingBoundaryParameterDefect",
}
MERGED_FIELDS = {"to", "cc", "bcc"}
WORD = re.compile(r"[A-Za-z0-9]{3,}")
GEN_WORDS = {
    "Dear",
    "customer",
    "Click",
    "here",
    "verify",
    "Verify",
    "evil",
    "hello",
    "world",
    "line1",
    "line2",
    "JUNK",
    "inv",
    "oice",
    "caf",
    "account",
    "locked",
    "login",
}


def unb64(value):
    return base64.b64decode(value) if value else None


def norm_text(text):
    return text.replace("\r\n", "\n").replace("\r", "\n").replace("\x00", "�")


def leaves(raw):
    """(type, content, kind) of each leaf shown."""
    tree, _ = parser._read_message(raw, OPTIONS)
    for part in tree.walk():
        if part.is_multipart():
            continue
        decoded = parser._decoded_part_body(part)
        if decoded is None:
            continue
        if part.media is parser.multipart.OPAQUE:
            kind = "OPAQUE"
        elif part.get("content-transfer-encoding") is None:
            kind = "NO_CTE"
        else:
            kind = "DECODED_" + str(part.transfer_encoding)
        yield parser._part_type(part), decoded, kind


class Report:
    def __init__(self):
        self.counts = collections.Counter()
        self.examples = collections.defaultdict(list)

    def add(self, kind, refused, path, detail):
        key = kind + (" (refused)" if refused else "")
        self.counts[key] += 1
        if len(self.examples[key]) < 6:
            self.examples[key].append((path, detail))


def compare(record, path, report):
    raw = open(path, "rb").read()
    parsed = parse_email(raw, extensions=True, body_values=False, options=OPTIONS)
    if parsed is None:
        return "jmap None"
    refused = bool(set(parsed["_ext"]["defects"]) & REFUSED) or bool(
        set(repeated_once_only_headers(parsed)) - MERGED_FIELDS
    )
    rparts = record["parts"]
    shas = {p.get("sha") for p in rparts}
    texts = [
        norm_text(unb64(p["utf"]).decode("utf-8", "replace"))
        for p in rparts
        if p.get("utf")
    ]
    seen = set(WORD.findall(" ".join(texts)))

    if parsed["textBody"] or parsed["htmlBody"] or parsed["attachments"]:
        for ptype, data, kind in leaves(raw):
            if hashlib.sha256(data).hexdigest() not in shas:
                detail = (ptype, data[:80], [(p["type"], p["cte"]) for p in rparts])
                report.add("LEAF_NOT_SCANNED_" + kind, refused, path, detail)

    for body in parsed["textBody"] + parsed["htmlBody"]:
        content = body.get("content")
        if not isinstance(content, str) or not content:
            continue
        if not body["type"].startswith("text/") or norm_text(content) in texts:
            continue
        unseen = set(WORD.findall(content)) - seen
        if not unseen:
            kind = "TEXT_DIFFERS_SAME_WORDS"
        elif unseen & GEN_WORDS:
            kind = "TEXT_READABLE_UNSEEN"
        else:
            kind = "TEXT_WORDS_UNSEEN"
        report.add(
            kind, refused, path, (body["type"], sorted(unseen)[:8], content[:100])
        )

    checked = {
        dispositions.checked_extension(unb64(p["filename"]).decode("utf-8", "replace"))
        for p in rparts
        if p.get("filename")
    }
    for attachment in parsed["attachments"]:
        name = attachment["name"]
        if not name or not attachment["content"]:
            # Nothing to save under that name.
            continue
        sha = hashlib.sha256(attachment["content"]).hexdigest()
        ext = name.rpartition(".")[2].lower().encode() if "." in name else None
        names = [unb64(p.get("filename")) for p in rparts if p.get("sha") == sha]
        if not any(
            n is not None
            and dispositions.checked_extension(n.decode("utf-8", "replace")) == ext
            for n in names
        ):
            kind = "NAME_EXT_UNSEEN" if ext not in checked else "NAME_ON_OTHER_CONTENT"
            report.add(kind, refused, path, (name, names))

    rsubject = unb64(record.get("subject"))
    if parsed["subject"] is not None and rsubject is not None:
        theirs = parser._one_line(rsubject.decode("utf-8", "replace"))
        theirs = unicodedata.normalize(
            "NFC", theirs.translate(parser._SUBJECT_STRIPPED_TABLE)
        ).strip()
        ours = parsed["subject"].strip()
        if ours != theirs:
            kind = "SUBJECT_LEFT_ENCODED" if "=?" in ours else "SUBJECT_DIFFERS"
            report.add(kind, refused, path, (ours[:100], theirs[:100]))

    addresses = {
        unb64(f["addr"]).decode("utf-8", "replace").lower()
        for f in record.get("from", [])
        if f.get("addr")
    }
    for sender in parsed["from"] or []:
        if sender["email"].lower() not in addresses:
            report.add("FROM_NOT_READ", refused, path, (sender["email"], addresses))
    return "refused" if refused else "accepted"


def main():
    logging.disable(logging.CRITICAL)
    jsonl, msgdir = sys.argv[1], sys.argv[2]
    counted = collections.Counter()
    report = Report()
    with open(jsonl, encoding="utf-8") as lines:
        for line in lines:
            if not line.startswith("{"):
                continue
            record = json.loads(line)
            if record.get("error"):
                counted["rspamd error"] += 1
                continue
            path = msgdir + "/" + record["file"].rpartition("/")[2]
            counted[compare(record, path, report)] += 1
    print(dict(counted))
    for kind, n in report.counts.most_common():
        print(f"\n== {kind}: {n}")
        for path, detail in report.examples[kind]:
            print("  ", path, repr(detail)[:400])


if __name__ == "__main__":
    main()
