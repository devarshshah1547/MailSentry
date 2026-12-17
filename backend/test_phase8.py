import sys
import os

sys.path.insert(0, os.path.abspath("."))

from parser import parse_raw_email
from analyzer import analyze_relay_path


def test_relay_path():
    # 1. Single hop with public IP
    single = """Received: from client.example (1.2.3.4) by mx.example; Tue, 1 Jan 2026 12:00:00 +0000"""
    res1 = parse_raw_email(single)
    ip1, path1 = analyze_relay_path(res1)
    assert ip1 == "1.2.3.4"
    assert len(path1) == 1
    assert path1[0].id == "hop-1"
    assert "1.2.3.4" in path1[0].detail
    assert path1[0].hostname == "client.example"
    assert path1[0].ip_classification == "public"

    # 2. Multi-hop across trusted internal boundary + forged/untrusted pre-boundary hop
    multi = """Received: from mx2.company.example (10.0.0.12) by mail.company.example; Tue, 1 Jan 2026 12:05:00 +0000
Received: from relay.external.net (8.8.4.4) by mx2.company.example; Tue, 1 Jan 2026 12:03:00 +0000
Received: from spoofed.local (192.168.1.55) by relay.external.net; Tue, 1 Jan 2026 12:01:00 +0000"""
    res2 = parse_raw_email(multi)
    ip2, path2 = analyze_relay_path(res2)

    # Must pick the public IP entering the trusted company.example boundary, NOT the private pre-boundary IP
    assert ip2 == "8.8.4.4"
    assert len(path2) == 3

    # Chronological checks
    assert path2[0].id == "hop-1"
    assert "192.168.1.55" in path2[0].detail
    assert path2[0].status == "UNVERIFIED"

    assert path2[1].id == "hop-2"
    assert "8.8.4.4" in path2[1].detail
    assert path2[1].label == "Boundary Ingress IP"
    assert path2[1].status == "OK"

    assert path2[2].id == "hop-3"
    assert "10.0.0.12" in path2[2].detail
    assert path2[2].ip_classification == "private"

    # 3. Private-only hops must never be reported as public origin IP
    private_only = """Received: from internal1.company.example (192.168.1.100) by mail.company.example; Tue, 1 Jan 2026 12:00:00 +0000"""
    res_priv = parse_raw_email(private_only)
    ip_priv, path_priv = analyze_relay_path(res_priv)
    assert ip_priv == "No Public Origin IP"
    assert len(path_priv) == 1
    assert path_priv[0].ip_classification == "private"

    # 4. No hops (graceful fallback)
    res3 = parse_raw_email("Subject: No received headers")
    ip3, path3 = analyze_relay_path(res3)
    assert ip3 == "Unknown"
    assert len(path3) == 0

    print("All Phase 8 tests passed.")


if __name__ == "__main__":
    test_relay_path()
