"""
Tests for the JMAP-style body structure parsing algorithm.

These tests verify the implementation of the parseStructure algorithm from
JMAP spec Section 4.1, with our modification that inline media types
are NOT added to attachments (unlike the spec example).
"""

import base64

import pytest

from jmap_email import parse_email
from jmap_email.parser import (
    _is_inline_media_type,
    _parse_message_content,
    _read_message,
)


def _stdlib_message(raw_bytes: bytes):
    """The MIME tree the parser builds for ``raw_bytes``."""
    return _read_message(raw_bytes)[0]


class TestIsInlineMediaType:
    """Tests for the _is_inline_media_type helper function."""

    def test_image_types_are_inline(self):
        """Image types should be considered inline media."""
        assert _is_inline_media_type("image/png") is True
        assert _is_inline_media_type("image/jpeg") is True
        assert _is_inline_media_type("image/gif") is True
        assert _is_inline_media_type("image/webp") is True

    def test_audio_types_are_inline(self):
        """Audio types should be considered inline media."""
        assert _is_inline_media_type("audio/mpeg") is True
        assert _is_inline_media_type("audio/ogg") is True
        assert _is_inline_media_type("audio/wav") is True

    def test_video_types_are_inline(self):
        """Video types should be considered inline media."""
        assert _is_inline_media_type("video/mp4") is True
        assert _is_inline_media_type("video/webm") is True
        assert _is_inline_media_type("video/ogg") is True

    def test_text_types_are_not_inline_media(self):
        """Text types should not be considered inline media."""
        assert _is_inline_media_type("text/plain") is False
        assert _is_inline_media_type("text/html") is False

    def test_application_types_are_not_inline_media(self):
        """Application types should not be considered inline media."""
        assert _is_inline_media_type("application/pdf") is False
        assert _is_inline_media_type("application/json") is False
        assert _is_inline_media_type("application/octet-stream") is False


class TestSimpleMessages:
    """Tests for simple (non-multipart) messages."""

    def test_simple_text_plain(self):
        """Simple text/plain message goes to textBody."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Simple Text
Content-Type: text/plain

Hello, world!"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["textBody"]) == 1
        assert content["textBody"][0]["type"] == "text/plain"
        assert "Hello, world!" in content["textBody"][0]["content"]
        assert len(content["htmlBody"]) == 1  # Copied per JMAP fallback
        assert len(content["attachments"]) == 0

    def test_simple_text_html(self):
        """Simple text/html message goes to htmlBody."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Simple HTML
Content-Type: text/html

<html><body><p>Hello, world!</p></body></html>"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["htmlBody"]) == 1
        assert content["htmlBody"][0]["type"] == "text/html"
        assert "<p>Hello, world!</p>" in content["htmlBody"][0]["content"]
        assert len(content["textBody"]) == 1  # Copied per JMAP fallback
        assert len(content["attachments"]) == 0


class TestMultipartAlternative:
    """Tests for multipart/alternative messages."""

    def test_alternative_text_and_html(self):
        """Both text and HTML parts should be in their respective arrays."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Alternative
Content-Type: multipart/alternative; boundary="boundary"

--boundary
Content-Type: text/plain

Plain text version.

--boundary
Content-Type: text/html

<p>HTML version.</p>

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["textBody"]) == 1
        assert content["textBody"][0]["type"] == "text/plain"
        assert "Plain text version" in content["textBody"][0]["content"]

        assert len(content["htmlBody"]) == 1
        assert content["htmlBody"][0]["type"] == "text/html"
        assert "<p>HTML version.</p>" in content["htmlBody"][0]["content"]

        assert len(content["attachments"]) == 0

    def test_alternative_text_only_copies_to_html(self):
        """If only text/plain in alternative, it should be copied to htmlBody."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Text Only Alternative
Content-Type: multipart/alternative; boundary="boundary"

--boundary
Content-Type: text/plain

Only plain text here.

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["textBody"]) == 1
        assert len(content["htmlBody"]) == 1
        assert content["textBody"][0]["content"] == content["htmlBody"][0]["content"]

    def test_alternative_html_only_copies_to_text(self):
        """If only text/html in alternative, it should be copied to textBody."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: HTML Only Alternative
Content-Type: multipart/alternative; boundary="boundary"

--boundary
Content-Type: text/html

<p>Only HTML here.</p>

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["textBody"]) == 1
        assert len(content["htmlBody"]) == 1
        assert content["textBody"][0]["content"] == content["htmlBody"][0]["content"]


class TestMultipartMixed:
    """Tests for multipart/mixed messages with attachments."""

    def test_mixed_with_text_and_attachment(self):
        """Text body and explicit attachment should be separated correctly."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Mixed with Attachment
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Body text.

--boundary
Content-Type: application/pdf
Content-Disposition: attachment; filename="doc.pdf"

PDF content here

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["textBody"]) == 1
        assert "Body text" in content["textBody"][0]["content"]

        assert len(content["attachments"]) == 1
        assert content["attachments"][0]["type"] == "application/pdf"
        assert content["attachments"][0]["name"] == "doc.pdf"
        assert content["attachments"][0]["disposition"] == "attachment"

    def test_explicit_attachment_disposition(self):
        """Parts with Content-Disposition: attachment always go to attachments."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Explicit Attachment
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Body.

--boundary
Content-Type: image/png
Content-Disposition: attachment; filename="image.png"

PNG data

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["attachments"]) == 1
        assert content["attachments"][0]["type"] == "image/png"
        assert content["attachments"][0]["disposition"] == "attachment"


class TestMultipartRelated:
    """Tests for multipart/related messages with inline resources."""

    def test_related_first_part_is_body(self):
        """First part in multipart/related should be body content."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Related
Content-Type: multipart/related; boundary="boundary"

--boundary
Content-Type: text/html

<html><body><img src="cid:image1"></body></html>

--boundary
Content-Type: image/png
Content-ID: <image1>

PNG data

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["htmlBody"]) == 1
        assert '<img src="cid:image1">' in content["htmlBody"][0]["content"]

    def test_related_subsequent_parts_are_attachments(self):
        """Parts after the first in multipart/related go to attachments."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Related with Image
Content-Type: multipart/related; boundary="boundary"

--boundary
Content-Type: text/html

<html><body><img src="cid:image1"></body></html>

--boundary
Content-Type: image/png
Content-ID: <image1>

PNG data

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        # The image at position > 0 in related should be an attachment
        assert len(content["attachments"]) == 1
        assert content["attachments"][0]["type"] == "image/png"
        assert content["attachments"][0]["cid"] == "image1"


class TestInlineMediaNotInAttachments:
    """
    Tests verifying our key modification: inline media types should NOT
    appear in attachments when they're body content.

    This is our deviation from the JMAP spec example where "C" appears
    in both textBody and attachments.
    """

    def test_inline_image_in_mixed_not_in_attachments(self):
        """
        Inline images in multipart/mixed (not related) should be in body arrays,
        NOT in attachments. This is the key "C" case from JMAP spec.
        """
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Inline Image in Mixed
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Text before image.

--boundary
Content-Type: image/jpeg
Content-Disposition: inline

JPEG data

--boundary
Content-Type: text/plain

Text after image.

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        # All three parts should be in textBody (mixed context)
        assert len(content["textBody"]) == 3
        assert content["textBody"][1]["type"] == "image/jpeg"
        # Image content is base64 encoded
        assert content["textBody"][1]["content"]  # Non-empty base64 string

        # The inline image should NOT be in attachments
        assert len(content["attachments"]) == 0

    def test_inline_image_with_cid_not_in_attachments(self):
        """Inline image with Content-ID should not be in attachments."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Inline with CID
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/html

<img src="cid:img1">

--boundary
Content-Type: image/png
Content-ID: <img1>
Content-Disposition: inline

PNG data

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        # The image should be in htmlBody, not attachments
        # (it's at position > 0 but in mixed, not related, so it's inline)
        assert len(content["attachments"]) == 0
        assert len(content["htmlBody"]) == 2
        assert content["htmlBody"][1]["type"] == "image/png"
        # Image content is base64 encoded
        assert content["htmlBody"][1]["content"]  # Non-empty base64 string


class TestComplexNestedStructure:
    """
    Tests for the complex nested structure from the JMAP spec example.

    Structure:
    multipart/mixed
      A: text/plain, inline
      multipart/mixed
        multipart/alternative
          multipart/mixed
            B: text/plain, inline
            C: image/jpeg, inline  <- KEY: should NOT be in attachments
            D: text/plain, inline
          multipart/related
            E: text/html
            F: image/jpeg
        G: image/jpeg, attachment
        H: application/x-excel
        J: message/rfc822
      K: text/plain, inline

    Expected with our modification:
    - textBody: [A, B, C, D, K]
    - htmlBody: [A, E, K]
    - attachments: [F, G, H, J]  <- C is NOT here
    """

    @pytest.fixture
    def complex_email(self):
        """Create the complex nested structure from JMAP spec example."""
        return b"""From: sender@example.com
To: recipient@example.com
Subject: Complex Nested Structure
Content-Type: multipart/mixed; boundary="outer"

--outer
Content-Type: text/plain
Content-Disposition: inline

A: First text part

--outer
Content-Type: multipart/mixed; boundary="inner-mixed"

--inner-mixed
Content-Type: multipart/alternative; boundary="alt"

--alt
Content-Type: multipart/mixed; boundary="mixed-in-alt"

--mixed-in-alt
Content-Type: text/plain
Content-Disposition: inline

B: Text in alternative

--mixed-in-alt
Content-Type: image/jpeg
Content-Disposition: inline

C: Inline image data

--mixed-in-alt
Content-Type: text/plain
Content-Disposition: inline

D: More text after image

--mixed-in-alt--

--alt
Content-Type: multipart/related; boundary="rel"

--rel
Content-Type: text/html

E: <html><body><img src="cid:f"></body></html>

--rel
Content-Type: image/jpeg
Content-ID: <f>

F: Related image data

--rel--

--alt--

--inner-mixed
Content-Type: image/jpeg
Content-Disposition: attachment; filename="g.jpg"

G: Attachment image data

--inner-mixed
Content-Type: application/x-excel

H: Excel data

--inner-mixed
Content-Type: message/rfc822

From: nested@example.com
Subject: J: Nested message

This is the nested email body.

--inner-mixed--

--outer
Content-Type: text/plain
Content-Disposition: inline

K: Last text part

--outer--"""

    def test_complex_structure_textbody(self, complex_email):
        """textBody should contain A, B, C, D, K."""
        message = _stdlib_message(complex_email)
        content = _parse_message_content(message)

        # Find text parts by their content markers
        text_parts = content["textBody"]
        text_contents = [
            base64.b64decode(p["content"]).decode("utf-8")
            if p["type"] == "image/jpeg"
            else p["content"]
            for p in text_parts
        ]

        assert any("A:" in c for c in text_contents), "A should be in textBody"
        assert any("B:" in c for c in text_contents), "B should be in textBody"
        assert any("C:" in c for c in text_contents), "C should be in textBody"
        assert any("D:" in c for c in text_contents), "D should be in textBody"
        assert any("K:" in c for c in text_contents), "K should be in textBody"

    def test_complex_structure_htmlbody(self, complex_email):
        """htmlBody should contain A, E, K."""
        message = _stdlib_message(complex_email)
        content = _parse_message_content(message)

        html_contents = [p["content"] for p in content["htmlBody"]]

        assert any("A:" in c for c in html_contents), "A should be in htmlBody"
        assert any("E:" in c for c in html_contents), "E should be in htmlBody"
        assert any("K:" in c for c in html_contents), "K should be in htmlBody"

    def test_complex_structure_attachments(self, complex_email):
        """attachments should contain F, G, H, J but NOT C."""
        message = _stdlib_message(complex_email)
        content = _parse_message_content(message)

        # Get all attachment content as strings for checking
        attachment_contents = []
        for att in content["attachments"]:
            if isinstance(att["content"], bytes):
                attachment_contents.append(
                    att["content"].decode("utf-8", errors="replace")
                )
            else:
                attachment_contents.append(str(att["content"]))

        # C should NOT be in attachments - this is the key test
        assert not any("C:" in c for c in attachment_contents), (
            "C should NOT be in attachments (our modification)"
        )

        # F, G, H, J should be in attachments
        assert any("F:" in c for c in attachment_contents), "F should be in attachments"
        assert any("G:" in c for c in attachment_contents), "G should be in attachments"
        assert any("H:" in c for c in attachment_contents), "H should be in attachments"
        # For message/rfc822, check by type since content parsing varies
        attachment_types = [att["type"] for att in content["attachments"]]
        assert (
            any("J:" in c for c in attachment_contents)
            or "message/rfc822" in attachment_types
        ), "J (message/rfc822) should be in attachments"

    def test_complex_structure_attachment_count(self, complex_email):
        """Should have exactly 4 attachments: F, G, H, J."""
        message = _stdlib_message(complex_email)
        content = _parse_message_content(message)

        assert len(content["attachments"]) == 4


class TestFilenameHandling:
    """Tests for filename-based classification."""

    def test_text_with_filename_not_first_is_attachment(self):
        """Text part with filename, not first, should be treated as attachment."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Text with Filename
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Body text.

--boundary
Content-Type: text/plain; name="readme.txt"

This is a text file attachment.

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        # First text/plain is body
        assert len(content["textBody"]) >= 1
        assert "Body text" in content["textBody"][0]["content"]

        # Second text/plain with filename should be attachment
        assert len(content["attachments"]) == 1
        assert content["attachments"][0]["name"] == "readme.txt"

    def test_first_part_with_filename_is_still_inline(self):
        """First part is inline even if it has a filename."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: First with Filename
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain; name="body.txt"

This is the body.

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        # First part should be body even with filename
        assert len(content["textBody"]) == 1
        assert "This is the body" in content["textBody"][0]["content"]
        assert len(content["attachments"]) == 0


class TestEdgeCases:
    """Tests for edge cases and error handling."""

    def test_empty_message(self):
        """Empty message should return empty arrays."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Empty

"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        # Should have some structure but may be empty
        assert "textBody" in content
        assert "htmlBody" in content
        assert "attachments" in content

    def test_deeply_nested_structure(self):
        """Deeply nested multipart structure should be handled."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Deep Nesting
Content-Type: multipart/mixed; boundary="l1"

--l1
Content-Type: multipart/mixed; boundary="l2"

--l2
Content-Type: multipart/mixed; boundary="l3"

--l3
Content-Type: text/plain

Deep nested text.

--l3--

--l2--

--l1--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["textBody"]) >= 1
        assert "Deep nested text" in content["textBody"][0]["content"]

    def test_unknown_content_type_is_attachment(self):
        """Unknown content types should be treated as attachments."""
        raw_email = b"""From: sender@example.com
To: recipient@example.com
Subject: Unknown Type
Content-Type: multipart/mixed; boundary="boundary"

--boundary
Content-Type: text/plain

Body.

--boundary
Content-Type: application/x-custom-type

Custom data.

--boundary--"""
        message = _stdlib_message(raw_email)
        content = _parse_message_content(message)

        assert len(content["attachments"]) == 1
        assert content["attachments"][0]["type"] == "application/x-custom-type"


class TestRfc8621Conformance:
    """Direct regression tests for RFC 8621 §4.1.4 conformance points
    that were violated in an earlier iteration:

    - ``partId`` must be consistent across ``bodyStructure``,
      ``textBody`` / ``htmlBody`` / ``attachments``, and ``bodyValues``.
    - ``bodyValues`` is keyed only for ``text/*`` parts.
    - ``bodyValues.value`` normalises CR / CRLF / LF to LF.
    - ``hasAttachment`` is true when at least one attachment has a
      disposition other than literally ``inline``.
    """

    def test_partid_consistent_across_bodystructure_and_bodyvalues(self):
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: s\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"plain\r\n"
            b"--X\r\n"
            b"Content-Type: text/html\r\n"
            b"\r\n"
            b"<p>html</p>\r\n"
            b"--X--\r\n"
        )
        parsed = parse_email(raw, body_structure=True, body_values=True)
        text_ids = [p["partId"] for p in parsed["textBody"]]
        html_ids = [p["partId"] for p in parsed["htmlBody"]]
        struct_ids = [
            sp["partId"]
            for sp in (parsed["bodyStructure"].get("subParts") or [])
            if sp.get("partId") is not None
        ]
        bv_ids = sorted(parsed["bodyValues"].keys())
        assert text_ids == ["1", "2"]
        assert html_ids == ["1", "2"]
        assert struct_ids == ["1", "2"]
        assert bv_ids == ["1", "2"]

    def test_bodyvalues_excludes_non_text_parts(self):
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: s\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"text\r\n"
            b"--X\r\n"
            b"Content-Type: image/png\r\n"
            b"Content-Transfer-Encoding: base64\r\n"
            b"Content-Disposition: inline\r\n"
            b"\r\n"
            b"iVBORw0KGgo=\r\n"
            b"--X--\r\n"
        )
        parsed = parse_email(raw)
        # textBody contains both the text and the image (rendered inline
        # per JMAP). bodyValues must only hold the text part.
        text_part_ids = {p["partId"] for p in parsed["textBody"]}
        bv_ids = set(parsed["bodyValues"].keys())
        image_ids = {
            p["partId"] for p in parsed["textBody"] if p["type"] == "image/png"
        }
        assert image_ids.issubset(text_part_ids)
        assert image_ids.isdisjoint(bv_ids)

    def test_bodyvalues_line_endings_normalised_to_lf(self):
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: s\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"crlf\r\nlf\nbarecr\rmix\r\n"
        )
        parsed = parse_email(raw)
        value = parsed["bodyValues"]["1"]["value"]
        assert "\r" not in value
        # Each input line break collapses to one LF.
        assert value.count("\n") == 4

    def test_hasattachment_true_for_non_inline_dispositions(self):
        # ``form-data`` (or any other non-``inline``) must still flip
        # hasAttachment per RFC 8621 §4.1.4. A type not known is an
        # attachment (RFC 2183 §2.8), as rspamd reads it.
        raw = (
            b"From: a@b.c\r\nTo: d@e.f\r\nSubject: s\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
            b"--X\r\n"
            b"Content-Type: application/pdf\r\n"
            b'Content-Disposition: form-data; name="upload"\r\n'
            b"\r\n"
            b"fake pdf\r\n"
            b"--X--\r\n"
        )
        parsed = parse_email(raw)
        assert parsed["attachments"][0]["disposition"] == "attachment"
        assert parsed["hasAttachment"] is True


class TestBoundaryReuseDefence:
    """Mailsploit-class defence: a child multipart that re-declares a
    boundary an ancestor uses has no delimiter of its own, as rspamd splits
    it: they all end the ancestor's parts. Readers that nest the next parts
    into the child show another tree, so the whole tree is dropped.

    Reference: RFC 2046 §5.1.1 ("The boundary value cannot appear in any
    of the encapsulated parts").
    """

    @pytest.mark.parametrize(
        "raw_email",
        [
            # The line break before a delimiter is the delimiter's, so the
            # child's header line has no empty line after it: not read here,
            # a multipart of "a" to mail-parser.
            b'Content-Type: multipart/mixed; boundary="a"\r\n'
            b"\r\n"
            b"--a\r\n"
            b'Content-Type: multipart/mixed; boundary="a"\r\n'
            b"\r\n"
            b"--a\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"smuggled body\r\n",
            # A Content-Type not read here (a comment after the type), the
            # boundary of the grandparent.
            b"Content-Type: multipart/mixed; boundary=a\r\n\r\n"
            b"--a\r\n"
            b"Content-Type: multipart/digest; boundary=b\r\n\r\n"
            b"--b\r\n"
            b"Content-Type: multipart/alternative (c); boundary=a\r\n\r\n"
            b"--a\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"smuggled body\r\n"
            b"--b--\r\n",
            # The grandparent's, cut by the parent's delimiter.
            b"Content-Type: multipart/mixed; boundary=a\r\n\r\n"
            b"--a\r\n"
            b"Content-Type: multipart/mixed; boundary=b\r\n\r\n"
            b"--b\r\n"
            b"Content-Type: multipart/alternative; boundary=a\r\n\r\n"
            b"--b\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"smuggled body\r\n"
            b"--a--\r\n",
            # In a multipart not read here (an unquoted "="), split by
            # mail-parser.
            b"Content-Type: multipart/mixed; boundary=a\r\n\r\n"
            b"--a\r\n"
            b"Content-Type: multipart/digest; boundary==b\r\n\r\n"
            b"--=b\r\n"
            b"Content-Type: multipart/alternative; boundary=a\r\n\r\n"
            b"--a\r\n"
            b"Content-Type: text/plain\r\n\r\n"
            b"smuggled body\r\n"
            b"--=b--\r\n",
        ],
        ids=["no-empty-line", "malformed-content-type", "grandparent", "in-opaque"],
    )
    def test_a_child_not_read_that_names_an_enclosing_boundary(self, raw_email):
        """Readers that take it for the multipart it names take the
        delimiters around it for its own: no part is shown."""
        defects: list[str] = []
        content = _parse_message_content(_stdlib_message(raw_email), defects=defects)
        assert (content["textBody"], content["attachments"]) == ([], [])
        message = _stdlib_message(raw_email)
        assert "BoundaryReuseAmbiguousStructure" in [
            d for p in message.walk() for d in p.structure_defects
        ]

    def test_a_child_read_that_mentions_the_boundary_is_shown(self):
        raw_email = (
            b"Content-Type: multipart/mixed; boundary=a\r\n\r\n"
            b"--a\r\n"
            b"Content-Type: text/plain\r\n"
            b"X-Note: multipart; boundary=a\r\n\r\n"
            b"body\r\n"
            b"--a--\r\n"
        )
        content = _parse_message_content(_stdlib_message(raw_email))
        assert [p["content"] for p in content["textBody"]] == ["body"]

    def test_a_child_not_read_that_names_another_boundary_is_opaque(self):
        raw_email = (
            b'Content-Type: multipart/mixed; boundary="a"\r\n'
            b"\r\n"
            b"--a\r\n"
            b'Content-Type: multipart/mixed; boundary="b"\r\n'
            b"\r\n"
            b"--a\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"body\r\n"
        )
        content = _parse_message_content(_stdlib_message(raw_email))
        assert [p["content"] for p in content["textBody"]] == ["body\r\n"]
        assert [(p["type"], p["content"]) for p in content["attachments"]] == [
            ("application/octet-stream", b"")
        ]

    def test_same_boundary_at_two_levels_yields_no_body_parts(self):
        raw_email = (
            b'Content-Type: multipart/mixed; boundary="a"\r\n'
            b"\r\n"
            b"--a\r\n"
            b'Content-Type: multipart/mixed; boundary="A"\r\n'
            b"\r\n"
            b"preamble\r\n"
            b"--a\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"smuggled body\r\n"
        )
        content = _parse_message_content(_stdlib_message(raw_email))
        assert not content["textBody"]
        assert not content["htmlBody"]
        assert not content["attachments"]

    def test_same_boundary_three_levels_deep_drops_all_inner_bodies(self):
        raw_email = (
            b'Content-Type: multipart/mixed; boundary="1"\r\n'
            b"\r\n"
            b"--1\r\n"
            b'Content-Type: multipart/mixed; boundary="2"\r\n'
            b"\r\n"
            b"--2\r\n"
            b'Content-Type: multipart/mixed; boundary="1"\r\n'
            b"\r\n"
            b"preamble\r\n"
            b"--2\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"hidden body\r\n"
            b"--2--\r\n"
            b"--1--\r\n"
        )
        content = _parse_message_content(_stdlib_message(raw_email))
        assert not content["textBody"]
        assert not content["htmlBody"]
        assert not content["attachments"]

    def test_distinct_boundaries_still_recurse(self):
        """Sanity check: when inner and outer use distinct boundary
        values the parser must still descend (no false positive)."""
        raw_email = (
            b'Content-Type: multipart/mixed; boundary="outer"\r\n'
            b"\r\n"
            b"--outer\r\n"
            b'Content-Type: multipart/mixed; boundary="inner"\r\n'
            b"\r\n"
            b"--inner\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"legitimate body\r\n"
            b"--inner--\r\n"
            b"--outer--\r\n"
        )
        content = _parse_message_content(_stdlib_message(raw_email))
        assert len(content["textBody"]) == 1
        assert "legitimate body" in content["textBody"][0]["content"]

    def test_outer_siblings_after_reuse_are_also_dropped(self):
        """Readers disagree on which siblings belong to the outer and which
        to the inner, so the defence drops the whole tree, not just the
        inner subtree. Sibling salvage would re-open the smuggling vector."""
        raw_email = (
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"preamble\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"hidden\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"would-be sibling\r\n"
            b"--X--\r\n"
        )
        content = _parse_message_content(_stdlib_message(raw_email))
        assert not content["textBody"]
        assert not content["htmlBody"]
        assert not content["attachments"]

    @pytest.mark.parametrize(
        ("subtype", "part_type"),
        [
            ("mixed", b"Content-Type: message/rfc822\r\n"),
            ("mixed", b"Content-Type: message/global\r\n"),
            ("mixed", b"Content-Type: message/rfc822;\r\n"),
            ("digest", b""),
            ("digest", b"not a field\r\n"),
        ],
    )
    @pytest.mark.parametrize(
        ("boundary", "reused"),
        [
            (b"X", True),
            (b'"\\X"', True),
            (b'"=?us-ascii?q?X?="', True),
            (b"in2; boundary*=us-ascii''X", True),
            (b"other", False),
        ],
    )
    def test_reuse_in_a_carried_message(self, subtype, part_type, boundary, reused):
        """mail-parser splits the attachment at ``--in``, the delimiter of a
        multipart it takes for still open."""
        raw_email = (
            b"From: a@b.co\r\n"
            b"Content-Type: multipart/" + subtype.encode() + b"; boundary=X\r\n"
            b"\r\n"
            b"--X\r\n" + part_type + b"\r\n"
            b"Content-Type: multipart/mixed; boundary=in\r\n"
            b"\r\n"
            b"--in\r\n"
            b"Content-Type: multipart/mixed; boundary=" + boundary + b"\r\n"
            b"\r\n"
            b"--X\r\n"
            b"Content-Type: application/x\r\n"
            b"\r\n"
            b"start\r\n"
            b"--in--\r\n"
            b"not scanned\r\n"
            b"--X--\r\n"
        )
        parsed = parse_email(raw_email, extensions=True)
        assert parsed is not None
        defects = parsed["_ext"]["defects"]
        assert ("BoundaryReuseAmbiguousStructure" in defects) is reused
        assert bool(parsed["attachments"]) is not reused

    @pytest.mark.parametrize(
        "text", [b"boundary = (0, 1)", b"boundary*=2", b"boundary=X is the edge"]
    )
    def test_the_text_of_a_carried_message_is_no_reuse(self, text):
        raw_email = (
            b"From: a@b.co\r\n"
            b"Content-Type: multipart/mixed; boundary=X\r\n\r\n"
            b"--X\r\n\r\n"
            b"note\r\n"
            b"--X\r\n"
            b"Content-Type: message/rfc822\r\n\r\n"
            b"From: c@d.co\r\n"
            b"Content-Type: text/plain\r\n\r\n" + text + b"\r\n"
            b"--X--\r\n"
        )
        parsed = parse_email(raw_email, extensions=True)
        assert parsed is not None
        assert "BoundaryReuseAmbiguousStructure" not in parsed["_ext"]["defects"]
        assert [v["value"] for v in parsed["bodyValues"].values()] == ["note"]
        assert len(parsed["attachments"]) == 1

    def test_defects_records_the_signal_when_caller_asks(self):
        """``BoundaryReuseAmbiguousStructure`` is emitted into the
        defects channel so a programmatic consumer can flag the
        message without having to inspect logs."""
        raw_email = (
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"--X\r\n"
            b'Content-Type: multipart/mixed; boundary="X"\r\n'
            b"\r\n"
            b"preamble\r\n"
            b"--X\r\n"
            b"Content-Type: text/plain\r\n"
            b"\r\n"
            b"x\r\n"
        )
        defects: list[str] = []
        _parse_message_content(_stdlib_message(raw_email), defects=defects)
        assert "BoundaryReuseAmbiguousStructure" in defects
