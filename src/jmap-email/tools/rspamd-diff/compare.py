"""Compare what jmap_email shows with what rspamd scanned.

Usage: python compare.py [--mpa] RSPAMD.jsonl MSGDIR

RSPAMD.jsonl holds one line per message of MSGDIR, written by
``rspamadm jmapdiff`` (jmapdiff.lua), or by ``mailparser-diff`` for
mail-parser. Reports, per kind, how many messages show something the reader
did not scan:

- LEAF_NOT_SCANNED_*: a part's content (text, or served for download) that
  is the content of no part read. Base64 with data after its first ``=``
  is LEAF_NOT_SCANNED_BASE64_AFTER_PADDING: the stock image reads on past
  it, the MPA's stops there (rspamd-base64-padding.patch);
- LEAF_SCANNED_WITH_MORE: base64 that mail-parser decodes past its first
  ``=``, what is before read as here, the rest as more bytes;
- LEAF_TRAILING_BLANKS_DIFFER: quoted-printable whose lines mail-parser
  reads without the blanks that end them (RFC 2045 §6.7), Python with;
- TEXT_READABLE_UNSEEN / TEXT_WORDS_UNSEEN: text shown with words rspamd's
  text parts do not hold (readable: words of gen.py's bodies);
  TEXT_DIFFERS_SAME_WORDS: the same words, written otherwise;
  TEXT_SCANNED_WITH_MORE: the beginning of a text read, the part's base64
  having data after its first ``=``, which the reader decoded on;
- TEXT_READ_AS_HTML: a text/plain body that rspamd read as HTML, so text
  in comments and attributes was not scanned;
- URL_HOST_UNSEEN: a host linked in a body (an href, or a URL the
  frontend linkifies in text) of no URL rspamd extracted;
- PART_LIMIT: rspamd stopped at its 10000 parts, so later parts went
  unscanned;
- NAME_EXT_UNSEEN / NAME_ON_OTHER_CONTENT: an attachment name whose
  extension rspamd did not check, or checked on another part;
- SUBJECT_LEFT_ENCODED / SUBJECT_DIFFERS, FROM_NOT_READ, REPLY_TO_DIFFERS;
- FROM_NO_DMARC: a sender shown where rspamd read several, so checked no
  DMARC;
- NO_RECORD: a message of MSGDIR the reader wrote no line for.

A message the backend refuses (``core/mda/refusal.py``) is counted apart.
The stock rspamd image has none of the MPA's patches (src/mpa/rspamd), so
text is read with ``fallback_charset=None``. With ``--mpa``, RSPAMD.jsonl
comes from the MPA's image, and text is read with the default options.
"""

import base64
import collections
import hashlib
import html
import importlib.util
import json
import logging
import os
import re
import sys
import unicodedata
import urllib.parse

from jmap_email import (
    ParseOptions,
    dispositions,
    parse_email,
    parser,
)

MPA = "--mpa" in sys.argv[1:]
OPTIONS = ParseOptions() if MPA else ParseOptions(fallback_charset=None)


def _refusable_defects():
    """The defects the backend refuses inbound mail for: its
    ``core.mda.refusal`` imports jmap_email only."""
    path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "../../../backend/core/mda/refusal.py",
    )
    spec = importlib.util.spec_from_file_location("refusal", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.REFUSABLE_DEFECTS


REFUSED = _refusable_defects()
WORD = re.compile(r"[A-Za-z0-9]{3,}")
# The frontend's linkify (renderers/linkify.ts).
LINKIFIED = re.compile(r"(?:https?://|www\.)[^\s<>\"']+", re.I)
TRAILING = set(".,;:!?'\"”’»)]}")
AUTHORITY = re.compile(
    r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9][a-z0-9-]*)*\.?(?::(\d{1,5}))?", re.I | re.A
)
IPV4 = re.compile(
    r"(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
)
AFTER_HOST = re.compile(r"[,;!)\]}]+$")
BEFORE_WWW = re.compile(r"[ \t\n\r\f\v\xa0(\"'<\[]")
AFTER_URL = re.compile(r"[ \t\n\r\f\v\"']")
# What the frontend shows of HTML no text of (roughly: an approximation that
# shows more, so a host found only here is worth a look, not proof).
UNSHOWN = re.compile(
    r"<!--.*?(?:-->|\Z)|<(script|style|title|head)\b.*?(?:</\1\s*>|\Z)", re.I | re.S
)
TAG = re.compile(r"<[^>]*>")
TRAILING_BLANKS = re.compile(rb"[ \t]+(?=[\r\n]|\Z)")
# Links only: rspamd lists no image URLs (task:get_urls).
LINKED = re.compile(r"""\bhref\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))""", re.I)
RSPAMD_MAX_PARTS = 10000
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


def host(url):
    """The host of ``url``, lowercased, or None."""
    url = url.strip()
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        name = urllib.parse.urlsplit(url).hostname
    except ValueError:
        return None
    return name.rstrip(".").lower() if name else None


def linkified(text):
    """The URLs linkify.ts makes links of in ``text``, trimmed as it does
    (``isLinkable``; its own tests run it against rspamd's cases)."""
    for found in LINKIFIED.finditer(text):
        url = found[0]
        while url and url[-1] in TRAILING:
            if url[-1] == ")" and url.count(")") <= url.count("("):
                break
            url = url[:-1]
        before = text[found.start() - 1 : found.start()]
        after = text[found.end() : found.end() + 1]
        if found[0][:4].lower() == "www." and before and not BEFORE_WWW.match(before):
            continue
        if after and not AFTER_URL.match(after) and not (after + before == "><"):
            continue
        rest = re.sub(r"(?i)^https?://", "", found[0])
        authority = re.split(r"[/?#]", rest, maxsplit=1)[0]
        if authority == rest and ":" not in authority:
            authority = AFTER_HOST.sub("", authority)
        if (
            authority == rest
            and ":" in authority
            and after
            and after not in " \t\n\r\f\v"
        ):
            continue
        valid = AUTHORITY.fullmatch(authority)
        if not valid or (valid[1] and not 1 <= int(valid[1]) <= 65535):
            continue
        name = authority.split(":", 1)[0].removesuffix(".")
        if re.search(r"(?i)(?:^|\.)(?:\d+|0x[0-9a-f]*)$", name) and not IPV4.fullmatch(
            name
        ):
            continue
        yield url


def shown_hosts(body):
    """Hosts a reader can follow in a body shown: the links of HTML, the
    URLs the frontend linkifies in its text."""
    content = body["content"]
    if body["type"] != "text/html":
        found = set(linkified(content))
    else:
        text = UNSHOWN.sub(" ", content)
        found = {html.unescape("".join(m)) for m in LINKED.findall(text)}
        # linkify.ts reads the text of elements next to a URL as glued.
        found |= set(linkified(html.unescape(TAG.sub("", text))))
    hosts = {host(url) for url in found}
    return {name for name in hosts if name}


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
        elif (
            part.transfer_encoding == "base64"
            and parser.multipart.base64_after_padding(part.raw_body)
        ):
            # Decoded up to the first "=", as the MPA's rspamd reads it
            # (rspamd-base64-padding.patch), not a stock one.
            kind = "BASE64_AFTER_PADDING"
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
    refused = bool(set(parsed["_ext"]["defects"]) & REFUSED)
    rparts = record["parts"]
    shas = {p.get("sha") for p in rparts}
    texts = [
        norm_text(unb64(p["utf"]).decode("utf-8", "replace"))
        for p in rparts
        if p.get("utf")
    ]
    seen = set(WORD.findall(" ".join(texts)))
    # Text rspamd read only in HTML parts: an alternative may hold it twice.
    html_texts = {
        norm_text(unb64(p["utf"]).decode("utf-8", "replace"))
        for p in rparts
        if p.get("utf") and p.get("html")
    } - {
        norm_text(unb64(p["utf"]).decode("utf-8", "replace"))
        for p in rparts
        if p.get("utf") and not p.get("html")
    }
    # None: a reader that extracts no URLs (mailparser-diff).
    url_hosts = None
    if "urls" in record:
        url_hosts = {host(unb64(u).decode("utf-8", "replace")) for u in record["urls"]}

    if len(rparts) >= RSPAMD_MAX_PARTS:
        report.add("PART_LIMIT", refused, path, len(rparts))

    first_paddings = {
        p["sha_first_padding"] for p in rparts if p.get("first_padding_prefix")
    }
    trimmed_shas = {p.get("sha_trimmed") for p in rparts} - {None}
    if parsed["textBody"] or parsed["htmlBody"] or parsed["attachments"]:
        for ptype, data, kind in leaves(raw):
            digest = hashlib.sha256(data).hexdigest()
            if digest in shas:
                continue
            detail = (ptype, data[:80], [(p["type"], p["cte"]) for p in rparts])
            trimmed = hashlib.sha256(TRAILING_BLANKS.sub(b"", data)).hexdigest()
            if digest in first_paddings:
                report.add("LEAF_SCANNED_WITH_MORE", refused, path, detail)
            elif trimmed in trimmed_shas:
                report.add("LEAF_TRAILING_BLANKS_DIFFER", refused, path, detail)
            else:
                report.add("LEAF_NOT_SCANNED_" + kind, refused, path, detail)

    bodies = {b["partId"]: b for b in parsed["textBody"] + parsed["htmlBody"]}
    for body in bodies.values():
        content = body.get("content")
        if not isinstance(content, str) or not content:
            continue
        unseen_hosts = url_hosts is not None and shown_hosts(body) - url_hosts
        if unseen_hosts:
            report.add("URL_HOST_UNSEEN", refused, path, sorted(unseen_hosts)[:4])
        if body["type"] == "text/plain" and norm_text(content) in html_texts:
            report.add("TEXT_READ_AS_HTML", refused, path, content[:100])
        if not body["type"].startswith("text/") or norm_text(content) in texts:
            continue
        unseen = set(WORD.findall(content)) - seen
        # Only for the cause expected: a body otherwise cut short would hide.
        past_padding = "Base64DataAfterPaddingDefect" in body.get("_ext", {}).get(
            "defects", ()
        )
        if past_padding and any(text.startswith(norm_text(content)) for text in texts):
            kind = "TEXT_SCANNED_WITH_MORE"
        elif not unseen:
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
        names = [
            unb64(p.get("filename"))
            for p in rparts
            if p.get("sha") == sha
            or (p.get("first_padding_prefix") and p["sha_first_padding"] == sha)
        ]
        if not any(
            n is not None
            and dispositions.checked_extension(n.decode("utf-8", "replace")) == ext
            for n in names
        ):
            if ext is None and attachment["type"] == "application/octet-stream":
                # Nothing opens it by its name or type.
                continue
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
    if parsed["from"] and len(record.get("from", [])) > 1:
        report.add("FROM_NO_DMARC", refused, path, (parsed["from"], addresses))
    # rspamd checks the first Reply-To, falling back to From.
    reply_to = unb64(record.get("reply_to"))
    if parsed["replyTo"] and reply_to is not None:
        theirs = reply_to.decode("utf-8", "replace").lower()
        ours = [a["email"].lower() for a in parsed["replyTo"]]
        if theirs not in ours:
            report.add("REPLY_TO_DIFFERS", refused, path, (ours[:3], theirs))
    return "refused" if refused else "accepted"


def main():
    logging.disable(logging.CRITICAL)
    jsonl, msgdir = [arg for arg in sys.argv[1:] if arg != "--mpa"]
    counted = collections.Counter()
    report = Report()
    read = set()
    # rspamd writes a type as sent, UTF-8 or not.
    with open(jsonl, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            if not line.startswith("{"):
                continue
            record = json.loads(line)
            name = str(record.get("file", "")).rpartition("/")[2]
            read.add(name)
            if record.get("error"):
                counted["rspamd error"] += 1
                continue
            counted[compare(record, msgdir + "/" + name, report)] += 1
    # A message the reader wrote nothing for was compared with nothing.
    for name in sorted(n for n in os.listdir(msgdir) if n.endswith(".eml")):
        if name not in read:
            report.add("NO_RECORD", False, msgdir + "/" + name, None)
    print(dict(counted))
    for kind, n in report.counts.most_common():
        print(f"\n== {kind}: {n}")
        for path, detail in report.examples[kind]:
            print("  ", path, repr(detail)[:400])


if __name__ == "__main__":
    main()
