import os
import sys
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app
from parser import parse_raw_email

client = TestClient(app)

SAMPLE_MULTIPART_EML = """Return-Path: <spoof-origin@malicious-vps.example>
Received: from mx.target.example (mx.target.example [198.51.100.42])
    by mail.company.example with ESMTPS; Mon, 01 Oct 2026 09:15:00 +0000
Received: from vps-node.example (vps-node.example [203.0.113.88])
    by mx.target.example with ESMTP; Mon, 01 Oct 2026 09:14:45 +0000
Authentication-Results: mail.company.example;
    spf=fail smtp.mailfrom=malicious-vps.example;
    dkim=fail header.d=company.example;
    dmarc=fail policy.dmarc=reject
Message-ID: <threat-eml-001@malicious-vps.example>
From: CEO Office <ceo@company.example>
Reply-To: external-wire@fraud-accounting.example
To: accountant@company.example
Subject: URGENT: Wire Transfer Authorization Required Immediately
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary="----=_Part_987654_123456"

------=_Part_987654_123456
Content-Type: text/plain; charset=UTF-8
Content-Transfer-Encoding: 7bit

URGENT: Please process the confidential payment of $85,000 immediately.
Confirm your password and verify credentials here: http://secure-login.paypa1.com/verify

------=_Part_987654_123456
Content-Type: text/html; charset=UTF-8
Content-Transfer-Encoding: 7bit

<html><body>
<p>URGENT: Please process the confidential payment of $85,000 immediately.</p>
<p>Confirm your password and verify credentials here: <a href="http://secure-login.paypa1.com/verify">Login</a></p>
</body></html>
------=_Part_987654_123456--
"""

SAMPLE_EML_WITH_ATTACHMENT = """From: HR Department <hr@company.example>
To: employee@company.example
Subject: Updated Employee Handbook
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="----=_Part_Attachment_Boundary"

------=_Part_Attachment_Boundary
Content-Type: text/plain; charset=UTF-8

Please find the attached handbook for your review.

------=_Part_Attachment_Boundary
Content-Type: application/octet-stream; name="handbook.pdf"
Content-Disposition: attachment; filename="handbook.pdf"
Content-Transfer-Encoding: base64

JVBERi0xLjQKJcTl8uXr...
------=_Part_Attachment_Boundary--
"""


def test_multipart_eml_parser_extraction():
    """Verify that RFC 822 multipart .eml structures extract headers, IPs, and body cleanly."""
    parsed = parse_raw_email(SAMPLE_MULTIPART_EML)
    assert parsed.from_email == "ceo@company.example"
    assert parsed.from_name == "CEO Office"
    assert parsed.reply_to_email == "external-wire@fraud-accounting.example"
    assert parsed.return_path_email == "spoof-origin@malicious-vps.example"
    assert "198.51.100.42" in parsed.received_ips
    assert "203.0.113.88" in parsed.received_ips
    assert "confidential payment" in parsed.body
    assert any("paypa1.com" in url for url in parsed.urls)


def test_eml_attachment_body_exclusion():
    """Verify attachments are excluded from textual content analysis."""
    parsed = parse_raw_email(SAMPLE_EML_WITH_ATTACHMENT)
    assert "attached handbook" in parsed.body
    assert "JVBERi0xLjQK" not in parsed.body


def test_analyze_email_endpoint_with_raw_eml():
    """Verify end-to-end POST /analyze-email processing of ingested .eml file content."""
    res = client.post("/analyze-email", json={"email_content": SAMPLE_MULTIPART_EML})
    assert res.status_code == 200
    data = res.json()

    assert data["source"] == "api"
    assert data["threat_level"] in ["HIGH", "CRITICAL"]
    assert data["risk_score"] >= 60
    assert data["sender"] == "ceo@company.example"
    assert data["reply_to"] == "external-wire@fraud-accounting.example"
    assert data["return_path"] == "spoof-origin@malicious-vps.example"

    # Verify authentication checks captured from headers
    auth_mechanisms = [a["mechanism"] for a in data["authentication"]]
    assert "SPF" in auth_mechanisms
    assert "DKIM" in auth_mechanisms
    assert "DMARC" in auth_mechanisms

    # Verify indicator presence
    indicators = [i["id"] for i in data["indicators"]]
    assert "replyto" in indicators or "sender-mismatch" in indicators


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
