
import re
from email import policy
from email.parser import BytesParser
from email.utils import getaddresses

MAX_EMAIL_SIZE = 5 * 1024 * 1024


def parse_eml_file(raw_data: bytes):
    """Extract metadata and reported authentication results from an EML file."""

    if not isinstance(raw_data, (bytes, bytearray)):
        raise TypeError("Email data must be bytes.")

    raw_data = bytes(raw_data)

    if not raw_data:
        raise ValueError("The uploaded email file is empty.")

    if len(raw_data) > MAX_EMAIL_SIZE:
        raise ValueError("Email file exceeds the 5 MB size limit.")

    message = BytesParser(
        policy=policy.default
    ).parsebytes(raw_data)

    def get_headers(name):
        return [
            str(value)
            for value in message.get_all(name, [])
        ]

    from_headers = get_headers("From")
    reply_headers = get_headers("Reply-To")

    from_addresses = getaddresses(from_headers)
    reply_addresses = getaddresses(reply_headers)

    sender_email = next(
        (address for _, address in from_addresses if address),
        ""
    )

    reply_email = next(
        (address for _, address in reply_addresses if address),
        ""
    )

    authentication_results = get_headers("Authentication-Results")
    received_spf = get_headers("Received-SPF")

    def extract_auth_status(method):
        pattern = (
            rf"\b{method}\s*=\s*"
            r"(pass|fail|softfail|neutral|none|temperror|permerror)\b"
        )

        statuses = []

        for header in authentication_results:
            matches = re.findall(pattern, header, re.IGNORECASE)
            statuses.extend(status.lower() for status in matches)

        return list(dict.fromkeys(statuses))

    spf_statuses = extract_auth_status("spf")

    for header in received_spf:
        match = re.search(
            r"^\s*(pass|fail|softfail|neutral|none|temperror|permerror)\b",
            header,
            re.IGNORECASE
        )
        if match:
            spf_statuses.append(match.group(1).lower())

    spf_statuses = list(dict.fromkeys(spf_statuses))

    sender_reply_mismatch = (
        bool(sender_email)
        and bool(reply_email)
        and sender_email.lower() != reply_email.lower()
    )

    return {
        "from": from_headers,
        "sender_email": sender_email,
        "reply_to": reply_headers,
        "reply_email": reply_email,
        "sender_reply_mismatch": sender_reply_mismatch,
        "return_path": get_headers("Return-Path"),
        "subject": str(message.get("Subject", "Not available")),
        "date": str(message.get("Date", "Not available")),
        "message_id": str(message.get("Message-ID", "Not available")),
        "received": get_headers("Received")[:5],
        "authentication_results": authentication_results,
        "received_spf": received_spf,
        "spf_status": spf_statuses,
        "dkim_status": extract_auth_status("dkim"),
        "dmarc_status": extract_auth_status("dmarc"),
        "dkim_signature_present": bool(
            message.get_all("DKIM-Signature", [])
        )
    }
