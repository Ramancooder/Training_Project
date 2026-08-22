"""Tests for PhishGuard's Flask routes, URL analyzer, and SQLite history."""

import sqlite3

import pytest

import app as phishguard


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """Use an isolated SQLite file for each test."""
    test_database = tmp_path / "phishguard_test.db"
    monkeypatch.setattr(phishguard, "DATABASE", test_database)
    phishguard.init_db()

    with phishguard.app.test_client() as test_client:
        yield test_client



def test_health_endpoint_returns_ok(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.get_json() == {
        "status": "ok",
        "application": "PhishGuard",
    }



def test_homepage_renders_dashboard(client):
    response = client.get("/")

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "PhishGuard" in page
    assert "Start an analysis" in page
    assert "Recent scan history" in page



def test_clean_example_url_has_no_configured_indicators(client):
    response = client.post("/", data={"url": "https://example.com/"})

    assert response.status_code == 200
    page = response.get_data(as_text=True)
    assert "No obvious indicators" in page
    assert "example.com" in page

    history = phishguard.get_history(10)
    assert len(history) == 1
    assert history[0]["hostname"] == "example.com"
    assert history[0]["risk_score"] == 0



def test_ip_http_and_sensitive_path_generate_findings(client):
    response = client.post(
        "/",
        data={"url": "http://192.0.2.10/login"},
    )

    assert response.status_code == 200
    report = phishguard.analyze_url("http://192.0.2.10/login")
    finding_titles = {finding["title"] for finding in report["findings"]}

    assert report["risk_score"] >= 25
    assert report["risk_score"] <= 100
    assert "IP address used as hostname" in finding_titles
    assert "HTTP scheme" in finding_titles
    assert "Potentially sensitive keywords" in finding_titles



def test_invalid_scheme_is_rejected_and_not_saved(client):
    response = client.post("/", data={"url": "ftp://example.com/file"})

    assert response.status_code == 200
    assert "Only HTTP and HTTPS URLs are supported" in response.get_data(as_text=True)
    assert phishguard.get_history(10) == []



def test_empty_url_is_rejected(client):
    response = client.post("/", data={"url": ""})

    assert response.status_code == 200
    assert "Enter a URL to analyze" in response.get_data(as_text=True)
    assert phishguard.get_history(10) == []



def test_score_is_capped_at_100():
    report = phishguard.analyze_url(
        "http://paypal-login-account.xn--exmple-cua.test:8080/"
        "verify/password/secure/update/confirm/banking/wallet/urgent/payment"
    )

    assert 0 <= report["risk_score"] <= 100



def test_url_without_scheme_is_normalized():
    normalized, parsed = phishguard.normalize_url("example.com/login")

    assert normalized == "http://example.com/login"
    assert parsed.scheme == "http"
    assert parsed.hostname == "example.com"


def test_brand_lookalike_is_reported():
    report = phishguard.analyze_url("https://paypa1.com/")
    finding_titles = {finding["title"] for finding in report["findings"]}

    assert "Possible brand lookalike spelling" in finding_titles
    assert report["risk_score"] >= 25


def test_unicode_mixed_script_hostname_is_reported():
    # The first two letters are Cyrillic characters that resemble Latin p and a.
    report = phishguard.analyze_url("https://раypal.com/login")
    finding_titles = {finding["title"] for finding in report["findings"]}

    assert "Internationalized hostname" in finding_titles
    assert "Mixed-script hostname" in finding_titles
    assert report["hostname_ascii"].startswith("xn--")


def test_very_long_url_is_rejected():
    with pytest.raises(ValueError, match="URL is too long"):
        phishguard.analyze_url("https://example.com/" + ("a" * 4100))


def test_api_discovery_and_rule_catalogue(client):
    discovery = client.get("/api/v1")
    rules = client.get("/api/v1/rules")

    assert discovery.status_code == 200
    assert discovery.get_json()["api_version"] == "v1"
    assert rules.status_code == 200
    rule_names = {rule["name"] for rule in rules.get_json()["rules"]}
    assert "Possible brand lookalike spelling" in rule_names
    assert "Mixed Latin/Greek/Cyrillic scripts" in rule_names


def test_api_scan_persists_and_returns_report(client):
    response = client.post(
        "/api/v1/scan",
        json={"url": "https://paypa1.com/"},
    )

    assert response.status_code == 201
    payload = response.get_json()
    assert payload["saved_to_history"] is True
    assert payload["report"]["risk_score"] >= 25
    assert payload["report"]["rule_version"] == phishguard.RULE_VERSION

    history = client.get("/api/v1/history?limit=5").get_json()
    assert history["count"] == 1
    assert history["records"][0]["hostname"] == "paypa1.com"


def test_api_rejects_invalid_payloads(client):
    no_json = client.post("/api/v1/scan", data="url=https://example.com")
    empty_json = client.post("/api/v1/scan", json={})
    invalid_url = client.post("/api/v1/scan", json={"url": "ftp://example.com"})

    assert no_json.status_code == 415
    assert empty_json.status_code == 400
    assert invalid_url.status_code == 400
    assert client.get("/api/v1/history").get_json()["count"] == 0


def test_api_stats_aggregate_successful_scans(client):
    client.post("/api/v1/scan", json={"url": "https://example.com/"})
    client.post("/api/v1/scan", json={"url": "http://192.0.2.10/login"})

    stats_response = client.get("/api/v1/stats")
    stats = stats_response.get_json()

    assert stats_response.status_code == 200
    assert stats["total_scans"] == 2
    assert stats["high_risk"] + stats["medium_risk"] + stats["low_risk"] + stats["no_obvious_indicators"] == 2
    assert stats["total_findings"] > 0


def test_history_limit_is_validated(client):
    assert client.get("/api/v1/history?limit=0").status_code == 400
    assert client.get("/api/v1/history?limit=51").status_code == 400
    assert client.get("/api/v1/history?limit=abc").status_code == 400


def test_security_headers_are_present(client):
    response = client.get("/")

    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"


def test_optional_api_key_protects_json_endpoints(client, monkeypatch):
    monkeypatch.setattr(phishguard, "PHISHGUARD_API_KEY", "unit-test-secret")

    blocked = client.get("/api/v1/history")
    allowed = client.get(
        "/api/v1/history",
        headers={"X-PhishGuard-API-Key": "unit-test-secret"},
    )

    assert blocked.status_code == 401
    assert allowed.status_code == 200


def test_cyrillic_homoglyph_spelling_is_reported():
    # The first 'a' is Cyrillic; the visible spelling resembles paypal.com.
    report = phishguard.analyze_url("https://pаypal.com/")
    finding_titles = {finding["title"] for finding in report["findings"]}

    assert "Possible brand lookalike spelling" in finding_titles
    assert report["risk_score"] >= 25
