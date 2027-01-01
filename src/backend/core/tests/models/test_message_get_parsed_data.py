"""Tests for ``Message.get_parsed_data`` exception handling.

Pins the documented graceful-degradation contract: if either
``Blob.get_content()`` (decompression, decryption, integrity check) or
``jmap_email.parse_email`` raises, the cached result is ``{}`` and
downstream consumers see the same shape they get for a blob-less
Message.
"""

from unittest.mock import MagicMock, PropertyMock, patch

import pytest

from core import factories, models
from core.api.serializers import MessageSerializer


@pytest.mark.django_db
class TestMessageGetParsedData:
    """Graceful-degradation contract for ``Message.get_parsed_data``."""

    def test_blob_value_error_returns_empty(self):
        """``Blob.get_content`` raises ``ValueError`` on decompression /
        decryption / integrity-check failure. The method must collapse
        to ``{}`` rather than propagating."""
        fake_blob = MagicMock()
        fake_blob.get_content.side_effect = ValueError("bad blob")
        message = models.Message()
        message.id = "test-id"

        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=fake_blob
        ):
            assert not message.get_parsed_data()
            # Cached on the instance — second call doesn't re-trigger.
            assert not message.get_parsed_data()
            assert fake_blob.get_content.call_count == 1

    def test_parse_error_returns_empty(self):
        """``parse_email`` returns ``None`` on unparseable bytes. The
        method must collapse to ``{}`` (same shape as the
        ValueError-on-blob-read path)."""
        fake_blob = MagicMock()
        fake_blob.get_content.return_value = b""  # parse_email rejects empty
        message = models.Message()
        message.id = "test-id"

        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=fake_blob
        ):
            assert not message.get_parsed_data()

    def test_no_blob_returns_empty(self):
        """A blob-less Message (draft skeleton, recovered DB row, …)
        returns ``{}`` without any I/O attempt."""
        message = models.Message()
        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=None
        ):
            assert not message.get_parsed_data()

    def test_discard_parsed_data_frees_the_cache_and_allows_reparse(self):
        """``discard_parsed_data`` releases the cache so a bulk reader can
        reclaim the memory, and a later read simply parses again.

        The cache holds a parse with body content inlined — roughly the size of
        the decoded message — so a caller walking a batch of them must be able
        to let each one go. Without that release, peak memory tracks the batch
        rather than the number of messages actually in flight.
        """
        raw = b"From: s@example.com\r\nSubject: t\r\n\r\nHello"
        fake_blob = MagicMock()
        fake_blob.get_content.return_value = raw
        message = models.Message()
        message.id = "test-id"

        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=fake_blob
        ):
            assert message.get_parsed_data()["preview"] == "Hello"
            assert fake_blob.get_content.call_count == 1

            message.discard_parsed_data()

            # Re-derived from scratch rather than served from the dropped cache.
            assert message.get_parsed_data()["preview"] == "Hello"
            assert fake_blob.get_content.call_count == 2

    def test_a_serialized_thread_holds_no_content(self):
        """Else a list of large messages keeps them all until its end."""
        thread = factories.ThreadFactory()
        for text in ("One", "Two"):
            factories.MessageFactory(
                thread=thread,
                raw_mime=f"From: s@example.com\r\n\r\n{text}".encode(),
                draft_blob=factories.BlobFactory(content=text.encode()),
            )
        messages = list(thread.messages.order_by("created_at"))

        data = MessageSerializer(messages, many=True).data

        assert [item["textBody"][0]["content"] for item in data] == ["One", "Two"]
        assert [item["draftBody"] for item in data] == ["One", "Two"]
        for message in messages:
            # pylint: disable-next=protected-access
            assert message._parsed_email_cache is None
            for name in ("blob", "draft_blob"):
                assert not models.Message._meta.get_field(name).is_cached(message)
            # Read again when asked for
            assert message.get_parsed_data()["preview"] in ("One", "Two")


@pytest.mark.django_db
class TestUnreadableContent:
    """A stored blob that no longer parses must reach the UI as an error,
    not as an empty message."""

    def _message_with_blob(self, content):
        fake_blob = MagicMock()
        if isinstance(content, Exception):
            fake_blob.get_content.side_effect = content
        else:
            fake_blob.get_content.return_value = content
        message = models.Message()
        message.id = "test-id"
        message.postmark = None
        return message, patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=fake_blob
        )

    def test_header_over_the_cap_is_reported_unreadable(self):
        """The retroactive case: bytes accepted under looser rules that the
        parser now refuses outright."""
        raw = b"From: a@example.com\r\nSubject: " + b"x" * 200_000 + b"\r\n\r\nbody\r\n"
        message, blob_patch = self._message_with_blob(raw)
        with blob_patch:
            assert message.get_parsed_data() == {}
            assert message.has_unreadable_content()
            assert message.get_stmsg_headers()["unreadable"] == "true"

    def test_blob_read_failure_is_reported_unreadable(self):
        """Decompression / decryption / integrity failure renders the same
        blank message, so it takes the same banner."""
        message, blob_patch = self._message_with_blob(ValueError("bad blob"))
        with blob_patch:
            assert message.has_unreadable_content()
            assert message.get_stmsg_headers()["unreadable"] == "true"

    def test_readable_message_is_not_flagged(self):
        """A message that parses carries no marker."""
        message, blob_patch = self._message_with_blob(
            b"From: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n"
        )
        with blob_patch:
            assert not message.has_unreadable_content()
            assert "unreadable" not in message.get_stmsg_headers()

    def test_discard_clears_a_previous_failure(self):
        """The failure flag describes the discarded parse, not the message.

        A bulk reader discards between passes; if the flag outlived the cache,
        a message whose blob reads fine on the second pass would still be
        rendered with the unreadable banner.
        """
        fake_blob = MagicMock()
        fake_blob.get_content.side_effect = [
            ValueError("bad blob"),
            b"From: a@example.com\r\nSubject: hi\r\n\r\nbody\r\n",
        ]
        message = models.Message()
        message.id = "test-id"
        message.postmark = None

        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=fake_blob
        ):
            assert message.has_unreadable_content()

            message.discard_parsed_data()

            assert not message.has_unreadable_content()

    def test_blobless_message_is_not_flagged(self):
        """A draft skeleton has no content to fail on — banner would be a
        false alarm on every empty draft."""
        message = models.Message()
        message.postmark = None
        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=None
        ):
            assert not message.has_unreadable_content()
            assert "unreadable" not in message.get_stmsg_headers()


@pytest.mark.django_db
class TestEncodingProblem:
    """A part the parser does not show as the spam filter read it (empty, or
    text read in the fallback charset) takes a banner, not a blank."""

    @pytest.mark.parametrize(
        ("part", "flagged"),
        [
            # Damaged base64: rspamd decodes it to garbage, the part is empty.
            (
                b"Content-Type: text/html\r\nContent-Transfer-Encoding: base64\r\n"
                b"\r\n<a href=https://evil.test>pay</a>\r\n",
                True,
            ),
            (
                b"Content-Type: application/pdf; name=a.pdf\r\n"
                b"Content-Transfer-Encoding: base64;\r\n\r\nJVBERi0=\r\n",
                True,
            ),
            # Not UTF-8 though it says so: read in the fallback charset.
            (b"Content-Type: text/plain; charset=utf-8\r\n\r\ncaf\xe9\r\n", True),
            (b"Content-Type: text/plain; charset=utf-8\r\n\r\ncaf\xc3\xa9\r\n", False),
            # A Content-Type that does not read: the text is an attachment.
            (b"Content-Type: text/plain;;; charset=utf-8\r\n\r\nhi\r\n", True),
            (b"Content-Type: text/plain; Windows-1252\r\n\r\nhi\r\n", True),
            (b"Content-Type: text/plain; charset=\r\n\r\nhi\r\n", True),
            (b"Content-Type: application/pdf; name=a.pdf\r\n\r\n%PDF\r\n", False),
            # A control character: so is the text.
            (b"Content-Type: text/plain\r\n\r\nl\x19heure\r\n", True),
            (b"Content-Type: text/html\r\n\r\n<p>l\x19heure</p>\r\n", True),
            (b"\r\nl\x19heure\r\n", True),
            (b"Content-Type: text/plain\r\n\r\na\tb\x0c\r\n", False),
            # Two types: so is the text. Twice the same is one.
            (
                b"Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nhi\r\n",
                True,
            ),
            (
                b"Content-Type: text/plain\r\nContent-Type: text/plain\r\n\r\nhi\r\n",
                False,
            ),
            # Plain text the spam filter reads as HTML: so is the text.
            (
                b"Content-Type: text/plain\r\n\r\n"
                b"<html><body><p>a</p><div>b</div></body></html>\r\n",
                True,
            ),
            (b"Content-Type: text/plain\r\n\r\n1 < 2, <b>hi</b>\r\n", False),
            (
                b"Content-Type: text/plain; name=page.txt\r\n"
                b"Content-Disposition: attachment; filename=page.txt\r\n\r\n"
                b"<html><body><p>a</p><div>b</div></body></html>\r\n",
                False,
            ),
            # A name that does not read: so is the text, unless sent as a file.
            (
                b"Content-Type: text/plain\r\n"
                b"Content-Disposition: inline; filename*=x-bogus''a.html\r\n\r\nhi\r\n",
                True,
            ),
            (
                b"Content-Type: text/plain\r\n"
                b"Content-Disposition: attachment; filename=my notes.txt\r\n\r\nhi\r\n",
                False,
            ),
            # A control character in a text file, attached as any file.
            (
                b"Content-Type: text/plain; name=log.txt\r\n"
                b"Content-Disposition: attachment; filename=log.txt\r\n"
                b"\r\nl\x19heure\r\n",
                False,
            ),
            # A delimiter in another case: no part is shown.
            (b"\r\nshown\r\n--B\r\n\r\nscanned apart\r\n", True),
            # A multipart shown without its parts (``_ext.withheld``).
            (
                b'Content-Type: multipart/mixed; boundary="x"; boundary="y"\r\n'
                b"\r\n--x\r\n\r\nhi\r\n--x--\r\n",
                True,
            ),
            (
                b'Content-Type: multipart/mixed; boundary="x"\r\n\r\nno delimiter\r\n',
                True,
            ),
            # Parts past the limit are left out.
            (
                b'Content-Type: multipart/mixed; boundary="x"\r\n\r\n'
                + b"--x\r\n\r\np\r\n" * 1001
                + b"--x--\r\n",
                True,
            ),
            (
                b'Content-Type: multipart/mixed; boundary="x"\r\n\r\n'
                b"--x\r\n\r\nhi\r\n--x--\r\n",
                False,
            ),
        ],
    )
    def test_marker(self, part, flagged):
        """The marker rides ``stmsg_headers``, apart from ``unreadable``."""
        raw = (
            b"From: a@example.com\r\nSubject: hi\r\nMIME-Version: 1.0\r\n"
            b'Content-Type: multipart/mixed; boundary="b"\r\n\r\n'
            b"--b\r\n" + part + b"--b--\r\n"
        )
        fake_blob = MagicMock()
        fake_blob.get_content.return_value = raw
        message = models.Message()
        message.id = "test-id"
        message.postmark = None
        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=fake_blob
        ):
            assert message.has_encoding_problem() is flagged
            headers = message.get_stmsg_headers()
            assert headers.get("encoding-problem") == ("true" if flagged else None)
            assert "unreadable" not in headers

    def test_blobless_message_is_not_flagged(self):
        """A draft skeleton has no part to flag."""
        message = models.Message()
        message.postmark = None
        with patch.object(
            models.Message, "blob", new_callable=PropertyMock, return_value=None
        ):
            assert not message.has_encoding_problem()


class TestGetStmsgHeaders:
    """``get_stmsg_headers`` projects ``postmark`` for the API."""

    def _headers(self, parsed_headers):
        return patch.object(
            models.Message, "get_parsed_data", return_value={"headers": parsed_headers}
        )

    def test_stmsg_headers_in_the_bytes_are_ignored(self):
        """A sender can write them."""
        message = models.Message()
        message.postmark = None
        with self._headers(
            [
                {"name": "X-StMsg-Sender-Auth", "value": "fail"},
                {"name": "X-StMsg-Widget-Referer", "value": "https://x"},
            ]
        ):
            assert message.get_stmsg_headers() == {}

    def test_postmark_is_projected(self):
        message = models.Message()
        message.postmark = {"auth": "none", "processing": "fail"}
        with self._headers([]):
            assert message.get_stmsg_headers() == {
                "sender-auth": "none",
                "processing-failed": "true",
            }

    def test_suspected_spam_marker_projected(self):
        """``postmark["spam"]`` (graded: possible/likely) surfaces verbatim as
        a ``spam`` marker for the inbox banner."""
        message = models.Message()
        message.postmark = {"spam": "likely"}
        with self._headers([]):
            assert message.get_stmsg_headers() == {"spam": "likely"}

    @pytest.mark.parametrize("marker", ["none", "old", "unknown"])
    def test_weak_transport_marker_projected(self, marker):
        """``postmark["tls"]`` surfaces verbatim: received in clear ("none"),
        over TLS below 1.2 ("old"), or through an MTA that did not say
        ("unknown")."""
        message = models.Message()
        message.postmark = {"tls": marker}
        with self._headers([]):
            assert message.get_stmsg_headers() == {"tls": marker}
