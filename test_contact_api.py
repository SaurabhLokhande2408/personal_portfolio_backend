import smtplib
import time
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from main import app

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated_rate_db(tmp_path, monkeypatch):
    """Give every test a clean isolated SQLite rate-limit DB."""
    db_file = tmp_path / "rate_limits.db"
    monkeypatch.setenv("CONTACT_RATE_LIMIT_DB", str(db_file))
    monkeypatch.setenv("CONTACT_RATE_LIMIT_MAX", "2")
    monkeypatch.setenv("CONTACT_RATE_LIMIT_WINDOW_HOURS", "24")
    monkeypatch.delenv("TRUST_PROXY_HEADERS", raising=False)


def _set_smtp_env(monkeypatch, use_ssl="false"):
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_PORT", "465" if use_ssl == "true" else "587")
    monkeypatch.setenv("SMTP_USER", "sender@example.test")
    monkeypatch.setenv("SMTP_PASSWORD", "test-app-secret")
    monkeypatch.setenv("CONTACT_RECIPIENT_EMAIL", "owner@example.test")
    monkeypatch.setenv("SMTP_USE_SSL", use_ssl)


def test_health_endpoint_reports_unconfigured_without_env(monkeypatch):
    for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "CONTACT_RECIPIENT_EMAIL"):
        monkeypatch.delenv(key, raising=False)
    res = client.get("/api/health")
    assert res.status_code == 200
    body = res.json()
    assert body["status"] == "ok"
    assert body["smtp_configured"] is False
    assert body["rate_limit"] == {"max_per_window": 2, "window_hours": 24}


def test_contact_rejects_invalid_email(monkeypatch):
    _set_smtp_env(monkeypatch)
    res = client.post(
        "/api/contact",
        json={"name": "Alex", "email": "not-an-email", "subject": "Hi", "message": "Hello there!"},
    )
    assert res.status_code == 422


def test_contact_rejects_short_message(monkeypatch):
    _set_smtp_env(monkeypatch)
    res = client.post(
        "/api/contact",
        json={"name": "Alex", "email": "alex@example.test", "subject": "Hi", "message": "Hey"},
    )
    assert res.status_code == 422


def test_contact_returns_503_when_smtp_missing(monkeypatch):
    for key in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "CONTACT_RECIPIENT_EMAIL"):
        monkeypatch.delenv(key, raising=False)
    res = client.post(
        "/api/contact",
        json={
            "name": "Alex",
            "email": "alex@example.test",
            "subject": "Collab",
            "message": "Interested in building an ML workflow together.",
        },
    )
    assert res.status_code == 503
    assert "Missing env vars" in res.json()["detail"]


def test_contact_sends_email_via_starttls(monkeypatch):
    _set_smtp_env(monkeypatch, use_ssl="false")
    fake_server = MagicMock()
    with patch("main.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = fake_server
        res = client.post(
            "/api/contact",
            json={
                "name": "Alex",
                "email": "alex@example.test",
                "subject": "Project Inquiry\r\nInjected",
                "message": "Would love to collaborate on a hackathon project!",
            },
        )

    assert res.status_code == 200
    assert res.json()["status"] == "sent"
    mock_smtp.assert_called_once_with("smtp.example.test", 587, timeout=15)
    fake_server.starttls.assert_called_once()
    fake_server.login.assert_called_once_with("sender@example.test", "test-app-secret")
    fake_server.send_message.assert_called_once()
    sent_msg = fake_server.send_message.call_args.args[0]
    assert sent_msg["To"] == "owner@example.test"
    assert sent_msg["Reply-To"] == "alex@example.test"
    assert "\n" not in sent_msg["Subject"]
    assert "\r" not in sent_msg["Subject"]


def test_contact_sends_email_via_ssl(monkeypatch):
    _set_smtp_env(monkeypatch, use_ssl="true")
    fake_server = MagicMock()
    with patch("main.smtplib.SMTP_SSL") as mock_ssl:
        mock_ssl.return_value.__enter__.return_value = fake_server
        res = client.post(
            "/api/contact",
            json={
                "name": "Priya",
                "email": "priya@example.test",
                "subject": "Hello",
                "message": "Great work on MEOW and Marcus!",
            },
        )

    assert res.status_code == 200
    mock_ssl.assert_called_once()
    fake_server.login.assert_called_once()
    fake_server.send_message.assert_called_once()


def test_contact_handles_smtp_auth_error(monkeypatch):
    _set_smtp_env(monkeypatch, use_ssl="false")
    fake_server = MagicMock()
    fake_server.login.side_effect = smtplib.SMTPAuthenticationError(535, b"Auth failed")
    with patch("main.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = fake_server
        res = client.post(
            "/api/contact",
            json={
                "name": "Alex",
                "email": "alex@example.test",
                "subject": "Hi",
                "message": "Testing authentication error handling.",
            },
        )

    assert res.status_code == 502
    assert "authentication failed" in res.json()["detail"].lower()


def test_rate_limit_blocks_third_email_from_same_ip_with_different_emails(monkeypatch):
    _set_smtp_env(monkeypatch)
    fake_server = MagicMock()
    with patch("main.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = fake_server

        r1 = client.post(
            "/api/contact",
            json={"name": "A", "email": "one@example.test", "subject": "1", "message": "First valid message."},
        )
        r2 = client.post(
            "/api/contact",
            json={"name": "B", "email": "two@example.test", "subject": "2", "message": "Second valid message."},
        )
        r3 = client.post(
            "/api/contact",
            json={"name": "C", "email": "three@example.test", "subject": "3", "message": "Third should be blocked!"},
        )

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert "Retry-After" in r3.headers
    assert int(r3.headers["Retry-After"]) > 0
    assert "2 messages per 24 hours" in r3.json()["detail"]
    assert "IP address" in r3.json()["detail"]
    assert fake_server.send_message.call_count == 2


def test_rate_limit_blocks_third_email_from_same_email_across_ips_case_insensitive(monkeypatch):
    _set_smtp_env(monkeypatch)
    monkeypatch.setenv("TRUST_PROXY_HEADERS", "true")
    fake_server = MagicMock()
    with patch("main.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = fake_server

        r1 = client.post(
            "/api/contact",
            headers={"X-Forwarded-For": "203.0.113.10"},
            json={"name": "Sam", "email": "Sam@Example.test", "subject": "1", "message": "Message one from IP A."},
        )
        r2 = client.post(
            "/api/contact",
            headers={"X-Forwarded-For": "203.0.113.11"},
            json={"name": "Sam", "email": "sam@example.test", "subject": "2", "message": "Message two from IP B."},
        )
        r3 = client.post(
            "/api/contact",
            headers={"X-Forwarded-For": "203.0.113.12"},
            json={"name": "Sam", "email": "SAM@EXAMPLE.TEST", "subject": "3", "message": "Message three blocked!"},
        )
        # Different IP + different email should still pass!
        r4 = client.post(
            "/api/contact",
            headers={"X-Forwarded-For": "203.0.113.99"},
            json={"name": "Other", "email": "other@example.test", "subject": "4", "message": "Fresh sender allowed!"},
        )

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert "email address" in r3.json()["detail"]
    assert r4.status_code == 200


def test_rate_limit_ignores_spoofed_xff_when_untrusted(monkeypatch):
    _set_smtp_env(monkeypatch)
    fake_server = MagicMock()
    with patch("main.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = fake_server

        for i in range(2):
            res = client.post(
                "/api/contact",
                headers={"X-Forwarded-For": f"198.51.100.{i}"},
                json={"name": "Spam", "email": f"s{i}@example.test", "subject": "S", "message": "Testing XFF spoofing."},
            )
            assert res.status_code == 200

        blocked = client.post(
            "/api/contact",
            headers={"X-Forwarded-For": "198.51.100.250"},
            json={"name": "Spam", "email": "s2@example.test", "subject": "S", "message": "Spoofed XFF must fail."},
        )
    assert blocked.status_code == 429


def test_rate_limit_expires_after_24_hours(monkeypatch):
    from main import _record_submission

    _set_smtp_env(monkeypatch)
    old_ts = time.time() - (24 * 3600 + 60)
    _record_submission("testclient", "alex@example.test", now=old_ts)
    _record_submission("testclient", "alex@example.test", now=old_ts)

    fake_server = MagicMock()
    with patch("main.smtplib.SMTP") as mock_smtp:
        mock_smtp.return_value.__enter__.return_value = fake_server
        res = client.post(
            "/api/contact",
            json={"name": "Alex", "email": "alex@example.test", "subject": "Back", "message": "Sending again next day!"},
        )
    assert res.status_code == 200
