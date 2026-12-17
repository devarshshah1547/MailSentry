import os
import sys
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.abspath(os.path.dirname(__file__)))

from main import app
from bec_detector import detect_bec_and_social_engineering

client = TestClient(app)


def test_example_bec_meeting_wire_redirection_bypass():
    """Verify the prompt's exact BEC scenario triggers all expected indicators cleanly."""
    body = (
        "Hello, I am currently attending an important meeting. "
        "Please transfer ₹85,000 to the new bank account immediately. "
        "Do not contact the finance department because this is confidential."
    )
    inds = detect_bec_and_social_engineering("Urgent Request", body)
    ids = {i.id for i in inds}

    assert "bec" in ids
    assert "bec-payment-redirection" in ids
    assert "bec-bypass-secrecy" in ids
    assert "soceng-authority" in ids

    # Every indicator must include explainable score_impact and evidence
    for ind in inds:
        assert ind.score_impact is not None and ind.score_impact > 0
        assert ind.evidence and len(ind.evidence) > 0
        assert ind.signal_type in {"bec", "social_engineering"}

    # Full endpoint check
    res = client.post(
        "/analyze-email",
        json={
            "email_content": f"From: Executive <exec@external-mail.example>\nSubject: Request\n\n{body}"
        },
    )
    assert res.status_code == 200
    data = res.json()
    assert data["threat_level"] in {"HIGH", "CRITICAL"}
    assert data["risk_score"] >= 80
    assert "BEC" in data["classification"]


def test_fake_invoice_gift_card_and_confidential_info():
    # 1. Fake overdue invoice with urgency & amount
    inv_inds = detect_bec_and_social_engineering(
        "Overdue Invoice #8841",
        "Please settle the overdue invoice of $12,450 immediately to avoid penalty.",
    )
    assert any(i.id == "bec-fake-invoice" for i in inv_inds)

    # 2. Gift card / unusual payment scam
    gift_inds = detect_bec_and_social_engineering(
        "Quick favor needed",
        "I am out of the office all day. Please buy 5 Apple gift cards and send me the scratch off code.",
    )
    gift_ids = {i.id for i in gift_inds}
    assert "bec-unusual-payment" in gift_ids
    assert "soceng-authority" in gift_ids

    # 3. Confidential employee/payroll data request
    conf_inds = detect_bec_and_social_engineering(
        "Payroll update",
        "Please send me the employee list and W-2s immediately for an urgent audit.",
    )
    assert any(i.id == "bec-confidential-info" for i in conf_inds)


def test_benign_keywords_do_not_trigger_high_risk():
    benign_cases = [
        ("Monthly Invoice #4821", "Your invoice is attached for your records. Payment was automatically processed. No action required."),
        ("Payment schedule", "Please review the payment schedule for Q3 during Friday's sync."),
        ("Urgent: Water maintenance", "Urgent notice: building water maintenance is scheduled tonight at 11 PM. No action is required."),
    ]
    for subj, body in benign_cases:
        res = client.post(
            "/analyze-email",
            json={"email_content": f"From: ops@company.example\nSubject: {subj}\n\n{body}"},
        )
        assert res.status_code == 200
        data = res.json()
        assert data["threat_level"] == "LOW", f"False positive on benign email '{subj}': {data}"
        assert data["risk_score"] < 30


def test_no_double_counting_header_and_signature_role():
    # Header already triggers exec-imp; signature merely repeating "Chief Executive Officer"
    # without an unavailability/meeting excuse must not trigger a second authority indicator.
    inds = detect_bec_and_social_engineering(
        "Wire request",
        "Please process the vendor payment of $5,000 today.\n\nRegards,\nChief Executive Officer",
        has_header_impersonation=True,
    )
    ids = [i.id for i in inds]
    assert len(ids) == len(set(ids))
    assert "soceng-authority" not in ids
