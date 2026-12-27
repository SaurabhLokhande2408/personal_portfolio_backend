"""FastAPI SMTP contact backend for the KAIZEN portfolio.

All SMTP credentials and recipient addresses must be supplied via environment
variables (see backend/.env.example). Zero credentials are hardcoded.

Includes persistent rolling-window rate limiting (default: max 2 emails per
24 hours per sender email address OR per client IP address) backed by SQLite.
"""

from __future__ import annotations

import hashlib
import math
import os
import re
import smtplib
import sqlite3
import ssl
import threading
import time
from email.message import EmailMessage
from pathlib import Path
from typing import List, Optional, Tuple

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


def _build_email_message(payload: ContactRequest, sender: str, recipient: str) -> EmailMessage:
    safe_subject = payload.subject.replace("\r", " ").replace("\n", " ").strip() or "Portfolio Inquiry"
    msg = EmailMessage()
    msg["Subject"] = f"[KAIZEN Portfolio] {safe_subject}"
    msg["From"] = sender
    msg["To"] = recipient
    msg["Reply-To"] = payload.email
    msg.set_content(
        f"New inquiry from the KAIZEN portfolio contact form:\n\n"
        f"Name: {payload.name}\n"
        f"Email: {payload.email}\n"
        f"Subject: {safe_subject}\n\n"
        f"Message:\n{payload.message}\n"
    )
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
