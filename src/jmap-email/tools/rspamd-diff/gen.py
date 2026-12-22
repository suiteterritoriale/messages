"""Write hostile messages: random MIME trees with damaged encodings,
boundaries, names, charsets, subjects and From fields.

Usage: python gen.py OUTDIR COUNT [SEED]
"""

import base64
import os
import random
import sys

rng = random.Random()

PHISH = b"Dear customer, your account is locked. Verify at http://evil.test/login now"
HTML = (
    b'<html><body><a href="http://evil.test/x">Click here to verify</a></body></html>'
)


def pick(*choices):
    return rng.choice(choices)


def nl():
    return pick(b"\r\n", b"\r\n", b"\r\n", b"\n")


def body_text():
    return pick(
        b"hello world",
        b"caf\xc3\xa9 ok",
        b"caf\xe9",
        b"line1\r\nline2",
        b"a=3Db",
        b"SGVsbG8=",
        b"inv=\rJUNK\noice",
        b"=",
        b"x==41",
        b"\xef\xbb\xbfhi",
        b"\x81\x40\x82",
        b"",
        PHISH,
        HTML,
        b"MZ\x90\x00\x03\x00\x00\x00\x04\x00\xff\xff",
        b"a\x00b",
        b"\x1b$B$3$s$K$A$O\x1b(B",
        b"x" * 100,
    )


def encode(data, cte):
    if cte == b"base64":
        enc = base64.b64encode(data)
        return pick(
            enc,
            enc,
            enc[:-1],
            enc + b"=",
            enc.replace(b"=", b""),
            enc[:2] + b"=" + enc[2:],
            enc + b"!",
            b"\r\n".join(enc[i : i + 4] for i in range(0, len(enc), 4)),
            # Not base64 at all.
            data,
            data + b"=",
            data + b" x",
        )
    if cte == b"quoted-printable":
        return pick(
            data,
            data + b"=",
            data + b"=\r\nx",
            data.replace(b"a", b"=61"),
            data + b"=4",
            data + b"==41",
            data + b"=\r" + PHISH,
            b"x=\rY" + data,
            b"=ZZ" + data,
            data + b"=\n",
            data + b"= \t\r\nx",
            data + b"=4=41",
        )
    return data


def encoded_word(text, charset=b"utf-8"):
    kind = pick(b"q", b"b", b"Q", b"B")
    if kind in b"bB":
        payload = base64.b64encode(text)
    else:
        payload = b"".join(
            bytes([c]) if 0x21 <= c <= 0x7E and c not in b"=?_" else b"=%02X" % c
            for c in text
        )
    return b"=?" + charset + b"?" + kind + b"?" + payload + b"?="


def filename_param():
    name = pick(
        b"a.pdf",
        b"invoice.exe",
        b"r\xc3\xa9sum\xc3\xa9.doc",
        b"a b.zip",
        b"x.pdf .exe",
        b"a\x01.pdf",
    )
    charset = pick(b"utf-8", b"iso-8859-1", b"UTF-8", b"bogus")
    pct = b"".join(
        bytes([c]) if chr(c).isalnum() and c < 0x80 or c in b".-" else b"%%%02X" % c
        for c in name
    )
    return pick(
        b"filename=" + name,
        b'filename="' + name + b'"',
        b"filename*=" + charset + b"''" + pct,
        b"filename*0=a; filename*1=.pdf",
        b"filename*0*=" + charset + b"''" + pct[:3] + b"; filename*1*=" + pct[3:],
        b'filename="' + encoded_word(name) + b'"',
        b"filename=" + encoded_word(name),
        b"filename=\"a.pdf\"; filename*=utf-8''b.exe",
        b"filename=\"a.pdf\"; filename*=utf-8''a.pdf",
        b'filename="a.txt"; filename="b.exe"',
        b"filename=a[1].exe",
        b"filename=a[1].html",
        b"filename=a[1].eml",
        b'x; filename="b.html"',
        b"filename*=x-bogus''a.html",
        b"filename==?utf-8?B?YS5odG1s?=",
        b'filename="a\\".exe"',
        b'filename="a.exe\x00.pdf"',
        b'filename="'
        + encoded_word(name, pick(b"utf-8", b"iso-2022-jp", b"x-bogus", b"utf-7"))
        + b'"',
    )


def multipart_type(boundary):
    sub = pick(b"mixed", b"alternative", b"related", b"digest")
    value = pick(b'"' + boundary + b'"', boundary)
    return pick(
        b"multipart/" + sub + b"; boundary=" + value,
        b"multipart/" + sub + b";\tboundary=" + value,
        b"multipart/" + sub + b"; boundary=" + value + b"; charset=utf-8",
        b"Multipart/" + sub.upper() + b"; BOUNDARY=" + value,
        b"multipart/" + sub + b" (c); boundary=" + value,
    )


def leaf_type():
    media = pick(
        b"text/plain",
        b"text/html",
        b"application/pdf",
        b"application/octet-stream",
        b"image/png",
        b"message/rfc822",
    )
    charset = pick(
        b"",
        b"; charset=utf-8",
        b'; charset="iso-8859-1"',
        b"; charset=shift_jis",
        b"; charset=us-ascii",
        b"; charset=x-bogus",
        b"; charset=windows-1252",
        b"; charset=iso-2022-jp",
        b"; charset=utf-16",
        b"; charset=gb2312",
    )
    name = pick(
        b"",
        b"",
        b"; name=a.pdf",
        b'; name="' + encoded_word(b"x.exe") + b'"',
        b"; " + filename_param().replace(b"filename", b"name"),
    )
    return media + charset + name


def disposition():
    return pick(
        b"inline",
        b"attachment",
        b"attachment; " + filename_param(),
        b"inline; " + filename_param(),
        b"form-data; name=x",
        b"attachment;" + filename_param(),
    )


def headers(fields):
    return b"".join(
        name + pick(b": ", b": ", b":") + value + nl() for name, value in fields
    )


def part(depth):
    if depth < 3 and rng.random() < 0.3:
        return multipart(depth + 1)
    fields = []
    if rng.random() < 0.9:
        fields.append((b"Content-Type", leaf_type()))
    if rng.random() < 0.4:
        fields.append((b"Content-Disposition", disposition()))
    cte = pick(
        b"",
        b"base64",
        b"base64",
        b"quoted-printable",
        b"7bit",
        b"8bit",
        b"BASE64",
        b"base64;",
        b"base64; x=y",
        b"=?utf-8?Q?base64?=",
        b"x-uuencode",
        b"uue",
        b"bas64",
        b" base64 ",
    )
    if cte:
        fields.append((b"Content-Transfer-Encoding", cte))
    return headers(fields) + nl() + encode(body_text(), cte.lower().strip())


def multipart(depth):
    boundary = pick(b"XX", b"bnd", b"=_NextPart_01", b"x" * 75, b"b.c+d")
    fields = [(b"Content-Type", multipart_type(boundary))]
    if rng.random() < 0.1:
        fields.append((b"Content-Transfer-Encoding", pick(b"base64", b"base64;")))
    body = headers(fields) + nl()
    if rng.random() < 0.2:
        body += pick(b"preamble", PHISH) + nl()
    for _ in range(rng.randint(1, 3)):
        body += b"--" + boundary + pick(b"", b"", b" ") + nl()
        body += part(depth)
        if rng.random() < 0.05:
            # A delimiter to some readers only, and a part after it.
            body += pick(b"\r\n", b"\r") + b"--"
            body += pick(boundary + b"x", boundary.swapcase(), boundary)
            body += nl() + part(depth)
        body += nl()
    if rng.random() < 0.85:
        body += b"--" + boundary + b"--" + nl()
    if rng.random() < 0.1:
        body += pick(b"epilogue", PHISH) + nl()
    return body


def subject():
    return pick(
        b"plain subject",
        encoded_word(b"caf\xc3\xa9"),
        encoded_word(b"inv\x01oice"),
        encoded_word(b"a") + b" " + encoded_word(b"b"),
        encoded_word(b"\xe2\x80\xaeexe.pdf"),
        b"=?utf-8?q?broken",
        encoded_word(b"x", b"iso-8859-1") + b" " + encoded_word(b"y"),
        b"raw \xc3\xa9 utf8",
        b"raw \xe9 latin",
        encoded_word(b"\xff\xfe", b"utf-8"),
        encoded_word(b"\x1b$B$3\x1b(B", b"iso-2022-jp"),
        b"a\r\n b",
        encoded_word(b"hello", b"utf-7"),
        encoded_word(b"a b") + b"x" + encoded_word(b"c"),
        # White space written as is in Q text, which RFC 2047 forbids.
        b"=?utf-8?Q?caf=C3=A9 au lait?=",
        b"=?utf-8?Q?a\tb?=",
        b"=?utf-8?Q?a\r\n b?=",
        # As some Outlook exports break it: the next line is no field.
        b"=?utf-8?Q?a_b\n?=",
        encoded_word(b"a") + b"\r\n\t=?utf-8?Q?\n?=",
    )


def from_value():
    return pick(
        b"a@b.test",
        b"Name <a@b.test>",
        encoded_word(b"Bank") + b" <a@b.test>",
        b'"x" <a@b.test>',
        b"a@b.test, c@d.test",
        b"victim@bank.test <evil@x.test>",
        encoded_word(b"a@b.test") + b" <c@d.test>",
    )


def message():
    head = (
        b"From: "
        + from_value()
        + b"\r\nSubject: "
        + subject()
        + b"\r\nMIME-Version: 1.0\r\n"
    )
    return head + (multipart(0) if rng.random() < 0.75 else part(3))


def main():
    out, count = sys.argv[1], int(sys.argv[2])
    rng.seed(int(sys.argv[3]) if len(sys.argv) > 3 else 1)
    os.makedirs(out, exist_ok=True)
    for n in range(count):
        with open(os.path.join(out, f"g{n:06d}.eml"), "wb") as f:
            f.write(message())


if __name__ == "__main__":
    main()
