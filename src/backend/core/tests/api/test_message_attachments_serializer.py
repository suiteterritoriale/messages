"""Tests for ``MessageSerializer``'s parsed parts: attachment names, body
parts."""

from unittest.mock import Mock

import pytest
from jmap_email import parse_email

from core.api.serializers import MessageSerializer


def _serialize_parsed_attachments(parsed_attachments):
    """Run ``get_attachments`` against a non-draft message whose parsed MIME
    exposes ``parsed_attachments``, bypassing DB and ``parse_email``."""
    instance = Mock()
    instance.id = "00000000-0000-0000-0000-000000000000"
    instance.has_attachments = True
    instance.is_draft = False
    instance.get_parsed_field.return_value = parsed_attachments
    return MessageSerializer().get_attachments(instance)


def test_get_attachments_preserves_present_name():
    """A MIME part that carries a ``filename`` keeps it verbatim."""
    result = _serialize_parsed_attachments(
        [{"name": "report.pdf", "size": 12, "type": "application/pdf"}]
    )
    assert [a["name"] for a in result] == ["report.pdf"]


@pytest.mark.parametrize(
    "attachment",
    [
        pytest.param({"size": 1, "type": "text/plain"}, id="missing-name"),
        pytest.param({"name": None, "size": 1, "type": "text/plain"}, id="none-name"),
        pytest.param({"name": "", "size": 1, "type": "text/plain"}, id="empty-name"),
    ],
)
def test_get_attachments_synthesizes_a_name(attachment):
    """A MIME part with no usable ``filename`` gets a synthesized name, so
    consumers never receive a null/empty one (regression: a null name crashed
    the frontend calendar-invite download button). The extension comes from
    the part's MIME type — ``text/plain`` here."""
    result = _serialize_parsed_attachments([attachment])
    assert result[0]["name"] == "unnamed.txt"


@pytest.mark.parametrize(
    ("content_type", "expected"),
    [
        pytest.param("image/gif", "unnamed.gif", id="gif"),
        pytest.param('text/calendar; charset="utf-8"', "unnamed.ics", id="parameters"),
        pytest.param("application/x-unknown", "unnamed", id="unknown-type"),
    ],
)
def test_get_attachments_passes_the_content_type_through(content_type, expected):
    """The serializer hands the part's type to the naming policy, so a
    forwarded nameless part stays openable by the recipient's OS. The mapping
    itself is covered in ``core/tests/services/test_attachments.py``."""
    result = _serialize_parsed_attachments(
        [{"name": None, "size": 1, "type": content_type}]
    )
    assert result[0]["name"] == expected


@pytest.mark.parametrize(
    ("data", "content", "is_truncated"),
    [
        pytest.param(b"aGVsbG8=", b"hello", False, id="whole"),
        pytest.param(b"aGVsbG8=\r\nd29ybGQ=", b"hello", True, id="data-after-padding"),
    ],
)
def test_get_attachments_tells_a_file_cut_short(data, content, is_truncated):
    """The parser reads base64 up to its padding: what it left out is told."""
    [parsed] = parse_email(
        b"From: a@example.com\r\nContent-Type: application/pdf\r\n"
        b"Content-Disposition: attachment; filename=a.pdf\r\n"
        b"Content-Transfer-Encoding: base64\r\n\r\n" + data + b"\r\n"
    )["attachments"]
    assert parsed["content"] == content

    [result] = _serialize_parsed_attachments([parsed])
    assert result["isTruncated"] is is_truncated
    assert result["isEncodingProblem"] is False
    assert result["size"] == len(content)


@pytest.mark.parametrize("field", ["textBody", "htmlBody"])
def test_body_parts_leave_out_the_parser_extensions(field):
    """A part's ``_ext`` (its defects) is the parser's, not the API's."""
    instance = Mock()
    part = {"partId": "1", "type": "text/plain", "content": ""}
    instance.get_parsed_field.return_value = [
        {**part, "isEncodingProblem": True, "_ext": {"defects": ["X"]}}
    ]
    result = getattr(MessageSerializer(), f"get_{field}")(instance)
    assert result == [{**part, "isEncodingProblem": True}]
    instance.get_parsed_field.assert_called_once_with(field)
