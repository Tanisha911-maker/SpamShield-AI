
import pytest
from email_parser import parse_eml_file


def make_email(headers, body="Test email body"):
    content = headers + "\r\n\r\n" + body
    return content.encode("utf-8")


def test_valid_email_parsing():
    raw_email = make_email(
        "From: Alice <alice@example.com>\r\n"
        "To: Tanisha <tanisha@example.net>\r\n"
        "Reply-To: Alice <alice@example.com>\r\n"
        "Subject: Project Meeting\r\n"
        "Authentication-Results: mx.example.com; "
        "spf=pass; dkim=pass; dmarc=pass\r\n"
        "DKIM-Signature: v=1; d=example.com; s=mail"
    )

    result = parse_eml_file(raw_email)

    assert result["sender_email"] == "alice@example.com"
    assert result["reply_email"] == "alice@example.com"
    assert result["subject"] == "Project Meeting"
    assert result["sender_reply_mismatch"] is False
    assert result["spf_status"] == ["pass"]
    assert result["dkim_status"] == ["pass"]
    assert result["dmarc_status"] == ["pass"]
    assert result["dkim_signature_present"] is True


def test_sender_reply_mismatch():
    raw_email = make_email(
        "From: Alice <alice@example.com>\r\n"
        "Reply-To: attacker@unknown.example\r\n"
        "Subject: Account Verification"
    )

    result = parse_eml_file(raw_email)

    assert result["sender_reply_mismatch"] is True


def test_missing_authentication_headers():
    raw_email = make_email(
        "From: Alice <alice@example.com>\r\n"
        "Subject: Weekly Update"
    )

    result = parse_eml_file(raw_email)

    assert result["spf_status"] == []
    assert result["dkim_status"] == []
    assert result["dmarc_status"] == []


def test_missing_reply_to():
    raw_email = make_email(
        "From: Alice <alice@example.com>\r\n"
        "Subject: Project Update"
    )

    result = parse_eml_file(raw_email)

    assert result["reply_email"] == ""
    assert result["sender_reply_mismatch"] is False


def test_empty_email_rejected():
    with pytest.raises(ValueError):
        parse_eml_file(b"")


def test_oversized_email_rejected():
    oversized_data = b"x" * (5 * 1024 * 1024 + 1)

    with pytest.raises(ValueError, match="5 MB"):
        parse_eml_file(oversized_data)


def test_malformed_email_handled():
    raw_email = b"not a valid email message"

    result = parse_eml_file(raw_email)

    assert result["subject"] == "Not available"
    assert result["spf_status"] == []
    assert result["dkim_status"] == []
    assert result["dmarc_status"] == []


def test_invalid_input_type():
    with pytest.raises(TypeError):
        parse_eml_file("this is not bytes")
