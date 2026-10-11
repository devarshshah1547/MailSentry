import os
import sys
from unittest.mock import patch
import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app
from models import EmailAnalysisRequest

client = TestClient(app)


def test_valid_request_success():
    """Verify standard legitimate email returns 200 and preserves expected response contract."""
    payload = {
        "email_content": "From: sender@example.com\nTo: recipient@example.com\nSubject: Hello\n\nTest email body content."
    }
    response = client.post("/analyze-email", json=payload)
    assert response.status_code == 200
    data = response.json()
    assert data["source"] == "api"
    assert data["threat_level"] in ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
    assert 0 <= data["risk_score"] <= 100
    assert data["confidence"] == 95
    assert data["sender"] == "sender@example.com"
    assert "forensic_summary" in data


def test_empty_and_whitespace_requests_return_422():
    """Verify that empty and whitespace-only payloads are rejected with HTTP 422."""
    # Empty string
    res_empty = client.post("/analyze-email", json={"email_content": ""})
    assert res_empty.status_code == 422
    assert "email_content cannot be empty" in str(res_empty.json())

    # Whitespace only
    res_ws = client.post("/analyze-email", json={"email_content": "   \n\t  \r\n  "})
    assert res_ws.status_code == 422
    assert "email_content cannot be empty" in str(res_ws.json())

    # Missing field
    res_missing = client.post("/analyze-email", json={})
    assert res_missing.status_code == 422


def test_payload_size_boundaries():
    """Verify payload size thresholds (at limit vs over limit)."""
    # 5,000,000 characters is the exact threshold limit
    limit = 5_000_000
    header = "From: a@b.com\nSubject: Test\n\n"

    # Exactly at limit: should be accepted (len == 5_000_000)
    at_limit_content = header + ("X" * (limit - len(header)))
    assert len(at_limit_content) == limit
    res_at_limit = client.post("/analyze-email", json={"email_content": at_limit_content})
    assert res_at_limit.status_code == 200

    # Above limit: 5_000_001 characters should return 413
    over_limit_content = at_limit_content + "Y"
    assert len(over_limit_content) == limit + 1
    res_over = client.post("/analyze-email", json={"email_content": over_limit_content})
    assert res_over.status_code == 413
    assert res_over.json()["detail"] == "Payload too large"


def test_unexpected_exception_sanitizes_error_details():
    """Verify internal exceptions return clean generic 500 without leaking stack traces or messages."""
    sensitive_error_msg = "DatabaseCredentialsLeakException: secret_key_12345 in /internal/sys/db.py"

    with patch("main.parse_raw_email", side_effect=RuntimeError(sensitive_error_msg)):
        res = client.post(
            "/analyze-email",
            json={"email_content": "From: test@example.com\nSubject: Test\n\nBody"},
        )
        assert res.status_code == 500
        data = res.json()

        # The error detail must be generic
        assert data["detail"] == "An unexpected error occurred during email analysis."

        # Verify sensitive implementation details and stack traces are NOT leaked
        assert sensitive_error_msg not in res.text
        assert "secret_key" not in res.text
        assert "RuntimeError" not in res.text
        assert "Traceback" not in res.text
        assert "/internal/sys" not in res.text


def test_http_exception_is_not_swallowed_or_converted_to_500():
    """Verify that HTTPExceptions (such as 413) preserve their status code and are not converted to 500."""
    res = client.post(
        "/analyze-email",
        json={"email_content": "A" * 5_000_001},
    )
    assert res.status_code == 413
    assert res.json()["detail"] == "Payload too large"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
