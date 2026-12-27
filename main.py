"""FastAPI SMTP contact backend for the KAIZEN portfolio.

All SMTP credentials and recipient addresses must be supplied via environment
variables (see backend/.env.example). Zero credentials are hardcoded.

Includes persistent rolling-window rate limiting (default: max 2 emails per
24 hours per sender email address OR per client IP address) backed by SQLite.
"""

from __future__ import annotations

import hashlib
import html
import math
import os
import re
import smtplib
import sqlite3
import ssl
import threading
import time
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr
from pathlib import Path
from typing import List, Optional, Tuple
from urllib.parse import quote

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.gzip import GZipMiddleware
from pydantic import BaseModel, Field, field_validator

BASE_DIR = Path(__file__).resolve().parent
ENV_PATH = BASE_DIR / ".env"
if ENV_PATH.exists():
    load_dotenv(ENV_PATH)

EMAIL_REGEX = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
DEFAULT_RATE_LIMIT_DB = (
    Path("/tmp/rate_limits.db") if os.getenv("VERCEL") else BASE_DIR / "rate_limits.db"
)
_RATE_LOCK = threading.Lock()


DEFAULT_ALLOWED_ORIGINS = ",".join(
    [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "https://saurabhlokhande.is-a.dev",
        "https://personal-portfolio-frontend-e6u4.vercel.app",
    ]
)


def _get_allowed_origins() -> List[str]:
    raw = os.getenv("ALLOWED_ORIGINS", DEFAULT_ALLOWED_ORIGINS)
    return [origin.strip().rstrip("/") for origin in raw.split(",") if origin.strip()]


def _get_rate_limit_settings() -> Tuple[int, int, Path]:
    try:
        max_emails = max(1, int(os.getenv("CONTACT_RATE_LIMIT_MAX", "2").strip()))
    except ValueError:
        max_emails = 2
    try:
        window_hours = max(1, int(os.getenv("CONTACT_RATE_LIMIT_WINDOW_HOURS", "24").strip()))
    except ValueError:
        window_hours = 24
    db_override = os.getenv("CONTACT_RATE_LIMIT_DB", "").strip()
    db_path = Path(db_override) if db_override else DEFAULT_RATE_LIMIT_DB
    return max_emails, window_hours * 3600, db_path


def _hash_identifier(namespace: str, value: str) -> str:
    """Hash IP/email before persisting so rate_limits.db never stores raw PII."""
    normalized = f"{namespace}:{value.strip().lower()}"
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _extract_client_ip(request: Request) -> str:
    trust_proxy = os.getenv("TRUST_PROXY_HEADERS", "false").strip().lower() in {"1", "true", "yes"}
    if trust_proxy:
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            return cf_ip
        forwarded = request.headers.get("x-forwarded-for", "").strip()
        if forwarded:
            first_ip = forwarded.split(",")[0].strip()
            if first_ip:
                return first_ip
    if request.client and request.client.host:
        return request.client.host
    return "unknown"


def _open_rate_db(db_path: Path) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), timeout=5.0)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS contact_submissions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip_hash TEXT NOT NULL,
            email_hash TEXT NOT NULL,
            created_at REAL NOT NULL
        )
        """
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_contact_ip_time ON contact_submissions (ip_hash, created_at)"
    )
    conn.execute(
        "CREATE INDEX IF NOT EXISTS idx_contact_email_time ON contact_submissions (email_hash, created_at)"
    )
    return conn


def _format_retry_wait(seconds: int) -> str:
    mins = max(1, math.ceil(seconds / 60))
    hours, rem_mins = divmod(mins, 60)
    if hours and rem_mins:
        return f"{hours}h {rem_mins}m"
    if hours:
        return f"{hours}h"
    return f"{rem_mins}m"


def _check_rate_limit(ip: str, email: str, now: Optional[float] = None) -> None:
    """Enforce max N emails per rolling window per sender email OR per IP address."""
    max_emails, window_seconds, db_path = _get_rate_limit_settings()
    ts = time.time() if now is None else now
    cutoff = ts - window_seconds
    ip_hash = _hash_identifier("ip", ip)
    email_hash = _hash_identifier("email", email)

    with _RATE_LOCK:
        conn = _open_rate_db(db_path)
        try:
            conn.execute("DELETE FROM contact_submissions WHERE created_at <= ?", (cutoff,))
            conn.commit()

            ip_rows = conn.execute(
                "SELECT created_at FROM contact_submissions WHERE ip_hash = ? AND created_at > ? ORDER BY created_at ASC",
                (ip_hash, cutoff),
            ).fetchall()
            email_rows = conn.execute(
                "SELECT created_at FROM contact_submissions WHERE email_hash = ? AND created_at > ? ORDER BY created_at ASC",
                (email_hash, cutoff),
            ).fetchall()

            wait_candidates: List[float] = []
            reasons: List[str] = []

            if len(ip_rows) >= max_emails:
                wait_candidates.append(ip_rows[0][0] + window_seconds - ts)
                reasons.append("this IP address")
            if len(email_rows) >= max_emails:
                wait_candidates.append(email_rows[0][0] + window_seconds - ts)
                reasons.append("this email address")

            if wait_candidates:
                retry_after = max(1, int(math.ceil(max(wait_candidates))))
                reason_text = " and ".join(reasons)
                wait_label = _format_retry_wait(retry_after)
                hours_window = window_seconds // 3600
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail=(
                        f"Limit reached: maximum {max_emails} messages per {hours_window} hours "
                        f"for {reason_text}. Please try again in {wait_label}."
                    ),
                    headers={"Retry-After": str(retry_after)},
                )
        finally:
            conn.close()


def _record_submission(ip: str, email: str, now: Optional[float] = None) -> None:
    _, _, db_path = _get_rate_limit_settings()
    ts = time.time() if now is None else now
    ip_hash = _hash_identifier("ip", ip)
    email_hash = _hash_identifier("email", email)

    with _RATE_LOCK:
        conn = _open_rate_db(db_path)
        try:
            conn.execute(
                "INSERT INTO contact_submissions (ip_hash, email_hash, created_at) VALUES (?, ?, ?)",
                (ip_hash, email_hash, ts),
            )
            conn.commit()
        finally:
            conn.close()


app = FastAPI(
    title="KAIZEN Portfolio Contact API",
    version="1.1.0",
    description="SMTP-backed contact form service with per-IP & per-email rolling rate limiting.",
)

app.add_middleware(GZipMiddleware, minimum_size=500)
app.add_middleware(
    CORSMiddleware,
    allow_origins=_get_allowed_origins(),
    allow_credentials=False,
    allow_methods=["GET", "POST", "OPTIONS"],
    allow_headers=["Content-Type"],
)


class ContactRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    email: str = Field(..., min_length=3, max_length=254)
    subject: str = Field(default="Portfolio Inquiry", max_length=180)
    message: str = Field(..., min_length=5, max_length=4000)

    @field_validator("name", "subject", "message", mode="before")
    @classmethod
    def strip_whitespace(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("Must be a string.")
        return value.strip()

    @field_validator("email", mode="before")
    @classmethod
    def validate_email_address(cls, value: str) -> str:
        if not isinstance(value, str):
            raise ValueError("Email must be a string.")
        cleaned = value.strip()
        if not EMAIL_REGEX.match(cleaned):
            raise ValueError("Please provide a valid email address.")
        return cleaned


class ContactResponse(BaseModel):
    status: str
    message: str


def _load_smtp_settings() -> dict:
    host = os.getenv("SMTP_HOST", "").strip()
    port_raw = os.getenv("SMTP_PORT", "587").strip()
    username = os.getenv("SMTP_USER", "").strip()
    password = os.getenv("SMTP_PASSWORD", "").strip()
    recipient = os.getenv("CONTACT_RECIPIENT_EMAIL", "").strip()
    sender = os.getenv("SMTP_FROM_EMAIL", username).strip()
    use_ssl = os.getenv("SMTP_USE_SSL", "false").strip().lower() in {"1", "true", "yes"}

    missing = [
        key
        for key, val in (
            ("SMTP_HOST", host),
            ("SMTP_USER", username),
            ("SMTP_PASSWORD", password),
            ("CONTACT_RECIPIENT_EMAIL", recipient),
        )
        if not val
    ]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=f"SMTP backend is not configured. Missing env vars: {', '.join(missing)}.",
        )

    try:
        port = int(port_raw)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="SMTP_PORT must be a valid integer.",
        ) from exc

    return {
        "host": host,
        "port": port,
        "username": username,
        "password": password,
        "recipient": recipient,
        "sender": sender or username,
        "use_ssl": use_ssl,
    }


PORTFOLIO_OWNER_NAME = "Saurabh Lokhande"
PORTFOLIO_SITE_URL = "https://saurabhlokhande.is-a.dev/"
IST = timezone(timedelta(hours=5, minutes=30))


def _build_email_message(payload: ContactRequest, sender: str, recipient: str) -> EmailMessage:
    safe_subject = payload.subject.replace("\r", " ").replace("\n", " ").strip() or "Portfolio Inquiry"
    safe_name = payload.name.replace("\r", " ").replace("\n", " ").strip()
    received_at = datetime.now(IST).strftime("%d %b %Y, %I:%M %p IST")

    msg = EmailMessage()
    msg["Subject"] = f"[Portfolio of {PORTFOLIO_OWNER_NAME}] {safe_subject}"
    msg["From"] = formataddr((f"Portfolio website of {PORTFOLIO_OWNER_NAME}", sender))
    msg["To"] = recipient
    msg["Reply-To"] = payload.email

    # Plain-text fallback
    msg.set_content(
        f"This message was sent from the Portfolio website of {PORTFOLIO_OWNER_NAME}\n"
        f"Website: {PORTFOLIO_SITE_URL}\n"
        f"Received: {received_at}\n"
        f"{'-' * 52}\n\n"
        f"Name:    {safe_name}\n"
        f"Email:   {payload.email}\n"
        f"Subject: {safe_subject}\n\n"
        f"Message:\n{payload.message}\n\n"
        f"{'-' * 52}\n"
        f"Reply directly to this email to respond to {safe_name}.\n"
    )

    # HTML template matching the portfolio's warm paper sketchbook UI
    esc_name = html.escape(safe_name)
    esc_email = html.escape(payload.email)
    esc_subject = html.escape(safe_subject)
    esc_message = html.escape(payload.message).replace("\r\n", "\n").replace("\n", "<br>")
    esc_time = html.escape(received_at)
    reply_mailto = f"mailto:{quote(payload.email)}?subject={quote(f'Re: {safe_subject}')}"

    html_body = f"""<!doctype html>
<html lang="en">
  <head>
    <meta charset="UTF-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1.0" />
    <title>New Message · Portfolio of {PORTFOLIO_OWNER_NAME}</title>
  </head>
  <body style="margin:0;padding:0;background-color:#F8F5EF;font-family:'DM Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,sans-serif;color:#242321;">
    <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#F8F5EF;padding:32px 16px;">
      <tr>
        <td align="center">
          <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="max-width:600px;background-color:#FFFDF9;border:2px solid #242321;border-radius:18px;overflow:hidden;box-shadow:5px 5px 0 #242321;">
            <!-- Top accent bar -->
            <tr>
              <td style="height:6px;background:linear-gradient(90deg,#A65E4F 0%,#D6B36A 55%,#89947D 100%);font-size:0;line-height:0;">&nbsp;</td>
            </tr>

            <!-- Header -->
            <tr>
              <td style="padding:28px 28px 18px 28px;border-bottom:1.5px dashed rgba(36,35,33,0.2);">
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0">
                  <tr>
                    <td style="vertical-align:middle;">
                      <span style="display:inline-block;padding:4px 10px;border:1.5px solid #242321;border-radius:999px;background-color:#D6B36A;color:#1A1815;font-family:'JetBrains Mono',Consolas,monospace;font-size:10px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;">
                        New Contact Message
                      </span>
                      <h1 style="margin:12px 0 4px 0;font-family:Georgia,'Times New Roman',serif;font-size:26px;line-height:1.15;color:#242321;font-weight:700;">
                        {PORTFOLIO_OWNER_NAME}
                      </h1>
                      <p style="margin:0;font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;color:#795548;letter-spacing:0.06em;">
                        Sent from the Portfolio website of {PORTFOLIO_OWNER_NAME}
                      </p>
                    </td>
                  </tr>
                </table>
              </td>
            </tr>

            <!-- Source highlight banner -->
            <tr>
              <td style="padding:16px 28px 0 28px;">
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#F1ECE2;border:1.5px solid #242321;border-radius:12px;">
                  <tr>
                    <td style="padding:12px 16px;font-size:12px;color:#45413D;line-height:1.5;">
                      <strong style="color:#A65E4F;">Source:</strong>
                      Contact form on the
                      <a href="{PORTFOLIO_SITE_URL}" style="color:#242321;font-weight:700;text-decoration:underline;text-decoration-color:#A65E4F;">Portfolio website of {PORTFOLIO_OWNER_NAME}</a>
                      &nbsp;·&nbsp;
                      <span style="font-family:'JetBrains Mono',Consolas,monospace;font-size:11px;color:#6E6860;">{esc_time}</span>
                    </td>
                  </tr>
                </table>
              </td>
            </tr>

            <!-- Sender details card -->
            <tr>
              <td style="padding:20px 28px 0 28px;">
                <table role="presentation" width="100%" cellspacing="0" cellpadding="0" border="0" style="background-color:#F8F5EF;border:1.5px solid rgba(36,35,33,0.28);border-radius:14px;">
                  <tr>
                    <td style="padding:14px 18px;border-bottom:1px dashed rgba(36,35,33,0.18);width:90px;font-family:'JetBrains Mono',Consolas,monospace;font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#795548;">
                      Name
                    </td>
                    <td style="padding:14px 18px 14px 0;border-bottom:1px dashed rgba(36,35,33,0.18);font-size:15px;font-weight:700;color:#242321;">
                      {esc_name}
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:14px 18px;border-bottom:1px dashed rgba(36,35,33,0.18);font-family:'JetBrains Mono',Consolas,monospace;font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#795548;">
                      Email
                    </td>
                    <td style="padding:14px 18px 14px 0;border-bottom:1px dashed rgba(36,35,33,0.18);font-size:14px;">
                      <a href="mailto:{esc_email}" style="color:#A65E4F;font-weight:600;text-decoration:none;">{esc_email}</a>
                    </td>
                  </tr>
                  <tr>
                    <td style="padding:14px 18px;font-family:'JetBrains Mono',Consolas,monospace;font-size:10px;font-weight:700;letter-spacing:0.12em;text-transform:uppercase;color:#795548;">
                      Subject
                    </td>
                    <td style="padding:14px 18px 14px 0;font-size:14px;font-weight:600;color:#242321;">
                      {esc_subject}
                    </td>
                  </tr>
                </table>
              </td>
            </tr>

            <!-- Message body -->
            <tr>
              <td style="padding:22px 28px 0 28px;">
                <p style="margin:0 0 8px 0;font-family:'JetBrains Mono',Consolas,monospace;font-size:10px;font-weight:700;letter-spacing:0.14em;text-transform:uppercase;color:#A65E4F;">
                  Message
                </p>
                <div style="background-color:#FFFDF9;border:2px solid #242321;border-radius:14px;padding:18px 20px;font-size:15px;line-height:1.65;color:#242321;">
                  {esc_message}
                </div>
              </td>
            </tr>

            <!-- Reply button -->
            <tr>
              <td style="padding:24px 28px 26px 28px;">
                <a href="{reply_mailto}" style="display:inline-block;padding:12px 22px;background-color:#A65E4F;color:#FFFDF9;border:2px solid #242321;border-radius:999px;font-family:'JetBrains Mono',Consolas,monospace;font-size:12px;font-weight:700;text-decoration:none;box-shadow:3px 3px 0 #242321;">
                  Reply to {esc_name} &#8599;
                </a>
              </td>
            </tr>

            <!-- Footer -->
            <tr>
              <td style="padding:16px 28px;background-color:#F1ECE2;border-top:1.5px solid #242321;font-family:'JetBrains Mono',Consolas,monospace;font-size:10px;color:#6E6860;line-height:1.6;">
                This email was sent from the contact form on the
                <strong style="color:#242321;">Portfolio website of {PORTFOLIO_OWNER_NAME}</strong>
                (<a href="{PORTFOLIO_SITE_URL}" style="color:#A65E4F;text-decoration:none;">{PORTFOLIO_SITE_URL}</a>).
                <br />
                Simply click Reply to respond directly to {esc_email}.
              </td>
            </tr>
          </table>
        </td>
      </tr>
    </table>
  </body>
</html>"""

    msg.add_alternative(html_body, subtype="html")
    return msg


def _dispatch_smtp_email(payload: ContactRequest, settings: dict) -> None:
    message = _build_email_message(payload, settings["sender"], settings["recipient"])
    context = ssl.create_default_context()

    if settings["use_ssl"]:
        with smtplib.SMTP_SSL(settings["host"], settings["port"], context=context, timeout=15) as server:
            server.login(settings["username"], settings["password"])
            server.send_message(message)
    else:
        with smtplib.SMTP(settings["host"], settings["port"], timeout=15) as server:
            server.ehlo()
            server.starttls(context=context)
            server.ehlo()
            server.login(settings["username"], settings["password"])
            server.send_message(message)


@app.get("/")
def root_status() -> dict:
    return {
        "status": "ok",
        "service": "KAIZEN Portfolio Contact API",
        "health": "/api/health",
        "contact": "/api/contact",
    }


@app.get("/api/health")
def health_check() -> dict:
    configured = all(
        bool(os.getenv(k, "").strip())
        for k in ("SMTP_HOST", "SMTP_USER", "SMTP_PASSWORD", "CONTACT_RECIPIENT_EMAIL")
    )
    max_emails, window_seconds, _ = _get_rate_limit_settings()
    return {
        "status": "ok",
        "smtp_configured": configured,
        "rate_limit": {
            "max_per_window": max_emails,
            "window_hours": window_seconds // 3600,
        },
    }


@app.post("/api/contact", response_model=ContactResponse)
def send_contact_email(payload: ContactRequest, request: Request) -> ContactResponse:
    settings = _load_smtp_settings()
    client_ip = _extract_client_ip(request)
    _check_rate_limit(client_ip, payload.email)

    try:
        _dispatch_smtp_email(payload, settings)
    except smtplib.SMTPAuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="SMTP authentication failed. Check SMTP_USER and SMTP_PASSWORD.",
        ) from exc
    except (smtplib.SMTPException, OSError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Failed to deliver message via SMTP server.",
        ) from exc

    _record_submission(client_ip, payload.email)

    return ContactResponse(
        status="sent",
        message="Message sent successfully. Thank you for reaching out!",
    )
