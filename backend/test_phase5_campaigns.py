import os
import sys
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app
from report_pdf import compute_sha256

client = TestClient(app)


def test_campaign_insufficient_history_single_email(tmp_path, monkeypatch):
    monkeypatch.setenv("MAILSENTRY_DB_PATH", str(tmp_path / "campaigns.db"))
    monkeypatch.setenv("IP_INTEL_ENABLED", "false")

    raw = (
        "Received: from relay.fakebank.com ([45.33.32.156]) by mx.victim.example;\n"
        "From: Support <support@fakebank.com>\n"
        "Subject: Account Verification Required\n\n"
        "Please verify your account at http://fakebank.com/login"
    )
    res = client.post("/analyze-email", json={"email_content": raw})
    assert res.status_code == 200

    sha, _ = compute_sha256(raw)
    corr = client.post("/campaigns/correlate", json={"sha256": sha})
    assert corr.status_code == 200
    data = corr.json()
    assert data["status"] == "insufficient_history"
    assert data["total_stored_emails"] == 1
    assert "requires multiple analysed emails" in data["campaign_summary"].lower()


def test_campaign_correlation_shared_domain_and_ip(tmp_path, monkeypatch):
    monkeypatch.setenv("MAILSENTRY_DB_PATH", str(tmp_path / "campaigns.db"))
    monkeypatch.setenv("IP_INTEL_ENABLED", "false")

    emails = [
        (
            "Received: from relay.fakebank.com ([45.33.32.156]) by mx.victim.example;\n"
            "Authentication-Results: mx.victim.example; spf=fail; dkim=fail; dmarc=fail\n"
            "From: Support <support@fakebank.com>\n"
            "Subject: Urgent Security Verification\n\n"
            "Verify your account immediately: http://fakebank.com/login"
        ),
        (
            "Received: from relay.fakebank.com ([45.33.32.156]) by mx.victim.example;\n"
            "Authentication-Results: mx.victim.example; spf=fail; dkim=fail; dmarc=fail\n"
            "From: Security <security@fakebank.com>\n"
            "Subject: Security Verification Alert\n\n"
            "Confirm your password immediately: http://fakebank.com/verify"
        ),
        (
            "Received: from relay.fakebank.com ([45.33.32.156]) by mx.victim.example;\n"
            "Authentication-Results: mx.victim.example; spf=fail; dkim=fail; dmarc=fail\n"
            "From: Alert <alert@fakebank.com>\n"
            "Subject: Immediate Security Alert\n\n"
            "Reset password now: http://fakebank.com/login"
        ),
    ]

    for raw in emails:
        assert client.post("/analyze-email", json={"email_content": raw}).status_code == 200

    sha_target, _ = compute_sha256(emails[2])
    corr = client.post("/campaigns/correlate", json={"sha256": sha_target})
    assert corr.status_code == 200
    data = corr.json()

    assert data["status"] == "correlated"
    assert data["total_stored_emails"] == 3
    assert len(data["related_emails"]) == 2
    assert data["campaign_risk_level"] in {"HIGH", "CRITICAL"}

    kinds = {(s["kind"], s["value"], s["strength"]) for s in data["shared_indicators"]}
    assert ("ip", "45.33.32.156", "STRONG") in kinds
    assert ("domain", "fakebank.com", "STRONG") in kinds

    node_types = {n["node_type"] for n in data["graph_nodes"]}
    assert {"sender", "domain", "ip", "email"} <= node_types
    assert len(data["graph_edges"]) > 0

    for rel in data["related_emails"]:
        assert rel["relationship_strength"] == "STRONG"
        assert len(rel["match_reasons"]) >= 2


def test_unrelated_emails_sharing_common_words_are_not_grouped(tmp_path, monkeypatch):
    monkeypatch.setenv("MAILSENTRY_DB_PATH", str(tmp_path / "campaigns.db"))
    monkeypatch.setenv("IP_INTEL_ENABLED", "false")

    e1 = (
        "Received: from mail.alpha-corp.org ([8.8.4.4]) by mx.target.example;\n"
        "From: HR <hr@alpha-corp.org>\n"
        "Subject: Urgent update on policy\n\n"
        "Please read the urgent update regarding Friday."
    )
    e2 = (
        "Received: from mail.beta-logistics.net ([1.1.1.1]) by mx.target.example;\n"
        "From: Ops <ops@beta-logistics.net>\n"
        "Subject: Urgent update on shipping\n\n"
        "Please note the urgent update on parcel delivery."
    )
    assert client.post("/analyze-email", json={"email_content": e1}).status_code == 200
    assert client.post("/analyze-email", json={"email_content": e2}).status_code == 200

    sha2, _ = compute_sha256(e2)
    corr = client.post("/campaigns/correlate", json={"sha256": sha2})
    assert corr.status_code == 200
    assert corr.json()["status"] == "no_matches"
    assert corr.json()["related_emails"] == []


def test_campaign_history_and_clear(tmp_path, monkeypatch):
    monkeypatch.setenv("MAILSENTRY_DB_PATH", str(tmp_path / "campaigns.db"))
    raw = "From: a@example.org\nSubject: History test\n\nHello world body content."
    assert client.post("/analyze-email", json={"email_content": raw}).status_code == 200

    hist = client.get("/campaigns/history")
    assert hist.status_code == 200
    assert hist.json()["count"] == 1

    cleared = client.delete("/campaigns/history")
    assert cleared.status_code == 200
    assert cleared.json()["removed"] == 1
    assert client.get("/campaigns/history").json()["count"] == 0
