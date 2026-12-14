from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import smtplib
import ssl
import threading
import time
import urllib.error
import urllib.request
import csv
import io
from collections import defaultdict
from contextlib import contextmanager
from datetime import datetime, timezone
from decimal import Decimal
from email.message import EmailMessage
from pathlib import Path
from typing import Any, Generator, Literal



from dotenv import load_dotenv

ROOT = Path(__file__).resolve().parent
load_dotenv(ROOT / ".env")

import psycopg2
import psycopg2.errors
from psycopg2.extras import Json, RealDictCursor

from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from pydantic import BaseModel, EmailStr, Field, ValidationError, field_validator, model_validator


# ---------------------------------------------------------------------------
# Environment & configuration
# ---------------------------------------------------------------------------
APP_ENV = os.getenv("HELPDESK_ENV", "development").strip().lower()
IS_PRODUCTION = APP_ENV == "production"


def _setting(name: str, dev_default: str) -> str:
    value = os.getenv(name, "").strip()
    if value:
        return value
    if IS_PRODUCTION:
        raise RuntimeError(f"Missing required environment variable {name} (HELPDESK_ENV=production)")
    print(f"[WARNING] {name} is not set - using a development default. Set it in .env.")
    return dev_default


def _int_setting(name: str, default: int, lo: int, hi: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        v = int(raw)
    except ValueError:
        raise RuntimeError(f"{name} must be an integer")
    if not (lo <= v <= hi):
        raise RuntimeError(f"{name} must be between {lo} and {hi}")
    return v


DATABASE_URL = _setting("DATABASE_URL", "postgresql://postgres:postgres@localhost:5432/innovatiview_helpdesk")
CORS_ORIGINS = [o.strip() for o in _setting("HELPDESK_CORS_ORIGINS", "*").split(",") if o.strip()]
ADMIN_PASSWORD = os.getenv("HELPDESK_ADMIN_PASSWORD", "").strip()
ADMIN_EMAIL = os.getenv("HELPDESK_ADMIN_EMAIL", "admin@innovatiview.local").strip()

PBKDF2_ITERATIONS = 240_000
SESSION_HOURS = _int_setting("HELPDESK_SESSION_HOURS", 12, 1, 168)
RESET_TOKEN_MINUTES = 30
RESET_URL_BASE = os.getenv("HELPDESK_RESET_URL_BASE", "").strip()
SLA_DAYS = _int_setting("HELPDESK_SLA_DAYS", 14, 1, 365)
DEFAULT_PENDING_THRESHOLD_HOURS = _int_setting("HELPDESK_PENDING_THRESHOLD_HOURS", 48, 1, 8760)
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW_SECONDS = 900
IP_MAX_FAILS = 50

SMTP_HOST = os.getenv("SMTP_HOST", "").strip()
SMTP_PORT = _int_setting("SMTP_PORT", 587, 1, 65535)
SMTP_USERNAME = os.getenv("SMTP_USERNAME", "").strip()
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
SMTP_FROM_EMAIL = os.getenv("SMTP_FROM_EMAIL", SMTP_USERNAME).strip()
SMTP_USE_TLS = os.getenv("SMTP_USE_TLS", "true").strip().lower() in ("1", "true", "yes", "on")
TICKET_EMAIL_ENABLED = os.getenv("TICKET_EMAIL_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on")
SMTP_MAX_RETRIES = max(1, _int_setting("SMTP_MAX_RETRIES", 3, 1, 10))

# Multi-worker throttle safety check
_HELPDESK_WORKERS = int(os.getenv("HELPDESK_WORKERS", "1").strip() or "1")
if IS_PRODUCTION and _HELPDESK_WORKERS > 1 and os.getenv("HELPDESK_USE_MEMORY_THROTTLE", "").lower() in ("1", "true", "yes"):
    raise RuntimeError(
        "In-memory login throttling is unsafe with HELPDESK_WORKERS>1. "
        "Remove HELPDESK_USE_MEMORY_THROTTLE or set HELPDESK_WORKERS=1."
    )

AI_ASSISTANT_NAME = "AD Shukla"
AI_API_KEY = os.getenv("AI_API_KEY", "").strip()
AI_BASE_URL = os.getenv("AI_BASE_URL", "https://api.openai.com/v1").strip().rstrip("/")
AI_MODEL = os.getenv("AI_MODEL", "gpt-4o-mini").strip()
AI_TIMEOUT_SECONDS = float(os.getenv("AI_TIMEOUT_SECONDS", "12.0"))

TEAMS = ["SOC", "NOC", "Operations", "Inventory"]
ROLES = ["user", "engineer", "admin"]
ADMIN_TYPES = {
    "operations_inventory_admin": "Operations & Inventory Admin",
    "soc_noc_admin": "SOC & NOC Admin",
}
PRIORITIES = ["Critical", "High", "Medium", "Low"]
ALL_TICKET_STATUSES = [
    "Open",
    "Assigned",
    "In Progress",
    "On Hold",
    "Awaiting Inventory",
    "Resolved",
    "Closed",
]
DEFAULT_PENDING_STATUSES = ["Open", "Assigned", "In Progress", "On Hold", "Awaiting Inventory"]
ACTIVE_STATUSES = DEFAULT_PENDING_STATUSES[:]

# Legal status transitions (Open is never reachable from an assigned state via /status)
STATUS_TRANSITIONS: dict[str, set[str]] = {
    "Open": {"Assigned", "In Progress", "On Hold", "Awaiting Inventory"},
    "Assigned": {"In Progress", "On Hold", "Awaiting Inventory", "Open"},
    "In Progress": {"On Hold", "Awaiting Inventory", "Open"},
    "On Hold": {"In Progress", "Awaiting Inventory", "Open"},
    "Awaiting Inventory": {"In Progress", "On Hold", "Open"},
    "Resolved": set(),
    "Closed": set(),
}

ASSET_TYPES = ["Laptop", "Desktop", "Monitor", "Keyboard", "Mouse", "Charger", "Phone", "Pendrive", "Other"]
ASSET_STATUS_EDITABLE = ["Available", "Recovered", "Faulty", "Retired"]
NEW_ASSET_REQUEST_TYPES = ["Laptop", "Charger", "Phone", "Keyboard", "Mouse", "Pendrive", "Other"]
USER_LOCATIONS = {"", "Noida Head Office", "Mundka", "Naraina", "Remote"}
WORK_LOCATIONS = {"Noida Head Office", "Mundka", "Naraina", "Work From Home"}
NOIDA_FLOORS = {"2nd Floor", "7th Floor", "8th Floor"}

EMP_CODE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_-]{1,31}$")
ASSET_CODE_RE = re.compile(r"^[A-Z0-9][A-Z0-9_\-/]{1,39}$")
HEX_RE = re.compile(r"^#[0-9a-fA-F]{6}$")
LOGO_RE = re.compile(r"^data:image/(png|jpeg|webp|gif);base64,[A-Za-z0-9+/]+=*$")
SIMPLE_EMAIL_RE = re.compile(r"^[^\s@<>]+@[^\s@<>]+\.[^\s@<>]{2,}$")

# Legacy categories (kept for backward compatibility in lookups, but NEVER inserted as aliases
# that collide with hd_category_configs UNIQUE(category, subcategory))
LEGACY_CATEGORIES: list[tuple[str, str, str]] = [
    # Hardware troubleshooting/repair is handled by Operations; stock and replacement
    # fulfilment stays with Inventory.
    ("Hardware", "Laptop/Desktop Hardware Issue", "Operations"),
    ("Hardware", "Keyboard/Mouse", "Operations"),
    ("Hardware", "Monitor/Display", "Operations"),
    ("Hardware", "Battery/Charger", "Operations"),
    ("Hardware", "Printer", "Operations"),
    ("Hardware", "USB/Peripheral", "Operations"),
    ("Hardware", "Other Hardware Issue", "Operations"),
    ("Hardware", "Laptop Replacement Request", "Inventory"),
    ("Software", "Operating System", "Operations"),
    ("Software", "Application Issue", "Operations"),
    ("Software", "Email / Outlook", "Operations"),
    ("Software", "Drivers", "Operations"),
    ("Software", "License Request", "Operations"),
    ("Network", "WiFi", "NOC"),
    ("Network", "VPN", "NOC"),
    ("Network", "LAN / Ethernet", "NOC"),
    ("Network", "Internet Connectivity", "NOC"),
    ("Security", "Phishing / Suspicious Email", "SOC"),
    ("Security", "Malware / Virus", "SOC"),
    ("Security", "Account Locked / Access", "SOC"),
    ("Security", "Data Leak Concern", "SOC"),
    ("Other", "Access Request", "Operations"),
    ("Other", "General Query", "Operations"),
    ("Other", "Other", "Operations"),
]
LEGACY_CATEGORY_INDEX = {(i.lower(), c.lower()): t for i, c, t in LEGACY_CATEGORIES}
ISSUE_PRIORITY = {
    "Security": "High",
    "Network": "Medium",
    "Network/NOC": "Medium",
    "VoIP": "Medium",
    "CCTV/Camera": "Medium",
    "Hardware": "Medium",
    "Software": "Medium",
    "INVENTORY": "Medium",
    "Other": "Low",
}
CATEGORY_PRIORITY = {
    "Data Leak Concern": "Critical",
    "Laptop Replacement Request": "Low",
    "License Request": "Low",
    "General Query": "Low",
    "Access Request": "Low",
}

# Canonical config seed. NOTE: category is the parent ("Hardware", "Software", "Network/NOC", ...).
# Only ONE row per (category, subcategory) — the table enforces this.
DEFAULT_CATEGORY_RULES: list[dict[str, str]] = [
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Laptop/Desktop Hardware Issue", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Keyboard/Mouse", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Monitor/Display", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Battery/Charger", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Printer", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "USB/Peripheral", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Other Hardware Issue", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Hardware", "category": "Hardware", "subcategory": "Laptop Replacement Request", "team": "Inventory", "priority": "Low"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Application Installation", "team": "Operations", "priority": "Low"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Application Not Working", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Operating System", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Antivirus/Security Software", "team": "SOC", "priority": "High"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Microsoft Office", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Login/Access Issue", "team": "SOC", "priority": "High"},
    {"issue_type": "Software", "category": "Software", "subcategory": "Other", "team": "Operations", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "LAN/Ethernet", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "Wi-Fi", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "Internet Connectivity", "team": "NOC", "priority": "High"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "VPN", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "IP Configuration", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "DNS/DHCP", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "Network Port Issue", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "Network Slow/Downtime", "team": "NOC", "priority": "High"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "VoIP/IP Phone", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "CCTV/Camera", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Network/NOC", "category": "Network/NOC", "subcategory": "Other", "team": "NOC", "priority": "Medium"},
    {"issue_type": "Other", "category": "Other", "subcategory": "Other", "team": "Operations", "priority": "Low"},
    # Inventory (New Asset Requests) — category MUST be INVENTORY to avoid collision with Hardware rows above
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Laptop", "team": "Inventory", "priority": "Medium"},
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Charger", "team": "Inventory", "priority": "Medium"},
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Phone", "team": "Inventory", "priority": "Medium"},
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Keyboard", "team": "Inventory", "priority": "Low"},
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Mouse", "team": "Inventory", "priority": "Low"},
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Pendrive", "team": "Inventory", "priority": "Low"},
    {"issue_type": "INVENTORY", "category": "INVENTORY", "subcategory": "Other", "team": "Inventory", "priority": "Low"},
]

app = FastAPI(
    title="Innovatiview Helpdesk API",
    version="2.1.1",
    docs_url=None if IS_PRODUCTION else "/docs",
    redoc_url=None,
    openapi_url=None if IS_PRODUCTION else "/openapi.json",
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "Accept"],
)


@app.middleware("http")
async def _security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Cache-Control"] = "no-store"
    resp.headers["Referrer-Policy"] = "no-referrer"
    resp.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if not request.url.path.startswith(("/docs", "/openapi.json")):
        resp.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    return resp


@app.exception_handler(RequestValidationError)
async def _validation_handler(_: Request, exc: RequestValidationError) -> JSONResponse:
    errs = exc.errors()
    msgs: list[str] = []
    for e in errs:
        loc = ".".join(str(x) for x in e.get("loc", []) if x not in ("body", "query", "path"))
        m = str(e.get("msg", "Invalid input")).replace("Value error, ", "")
        msgs.append(f"{loc}: {m}" if loc else m)
    detail = "; ".join(msgs[:5]) if msgs else "Invalid input"
    return JSONResponse(status_code=422, content={"detail": detail})


@contextmanager
def db() -> Generator[Any, None, None]:
    con = psycopg2.connect(DATABASE_URL)
    cur = con.cursor(cursor_factory=RealDictCursor)
    try:
        yield cur
        con.commit()
    except Exception:
        con.rollback()
        raise
    finally:
        cur.close()
        con.close()


def jv(v: Any) -> Any:
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")
    if isinstance(v, Decimal):
        return float(v)
    return v


def clean(row: dict | None) -> dict | None:
    return {k: jv(v) for k, v in row.items()} if row else None


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def hash_password(password: str, salt: str | None = None) -> tuple[str, str]:
    salt = salt or secrets.token_hex(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt), PBKDF2_ITERATIONS).hex()
    return salt, digest


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    if not salt or not expected_hash:
        return False
    try:
        _, candidate = hash_password(password, salt)
    except ValueError:
        return False
    return hmac.compare_digest(candidate, expected_hash)


_DUMMY_SALT = secrets.token_hex(16)


def check_password_policy(p: str) -> str:
    if len(p) < 8 or len(p) > 128:
        raise ValueError("Password must be 8-128 characters")
    if not re.search(r"[A-Za-z]", p) or not re.search(r"[0-9]", p):
        raise ValueError("Password must contain letters and numbers")
    return p


# ---------------------------------------------------------------------------
# Schema
# ---------------------------------------------------------------------------
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS hd_sla_categories (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    resolution_hours INT NOT NULL CHECK (resolution_hours BETWEEN 1 AND 8760),
    warn_hours INT NOT NULL DEFAULT 0 CHECK (warn_hours >= 0),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    is_deleted BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hd_sla_rules (
    issue_type TEXT NOT NULL,
    category TEXT NOT NULL,
    sla_id TEXT NOT NULL REFERENCES hd_sla_categories(id),
    PRIMARY KEY (issue_type, category)
);

CREATE TABLE IF NOT EXISTS hd_users (
    employee_code TEXT PRIMARY KEY,
    full_name TEXT NOT NULL,
    email TEXT NOT NULL,
    phone TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK (role IN ('user','engineer','admin')),
    team TEXT CHECK (team IN ('SOC','NOC','Operations','Inventory')),
    admin_type TEXT CHECK (admin_type IN ('operations_inventory_admin','soc_noc_admin')),
    designation TEXT NOT NULL DEFAULT '',
    department TEXT NOT NULL DEFAULT '',
    reporting_manager TEXT NOT NULL DEFAULT '',
    office_location TEXT NOT NULL DEFAULT '',
    password_salt TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    force_change BOOLEAN NOT NULL DEFAULT FALSE,
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    deactivated_at TIMESTAMPTZ,
    deactivated_reason TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX IF NOT EXISTS hd_users_email_uq ON hd_users (LOWER(email));

CREATE TABLE IF NOT EXISTS hd_sessions (
    token_hash TEXT PRIMARY KEY,
    employee_code TEXT NOT NULL REFERENCES hd_users(employee_code) ON DELETE CASCADE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS hd_sessions_emp_idx ON hd_sessions (employee_code);

CREATE TABLE IF NOT EXISTS hd_password_resets (
    token_hash TEXT PRIMARY KEY,
    employee_code TEXT NOT NULL REFERENCES hd_users(employee_code) ON DELETE CASCADE,
    expires_at TIMESTAMPTZ NOT NULL,
    used BOOLEAN NOT NULL DEFAULT FALSE
);

CREATE TABLE IF NOT EXISTS hd_assets (
    asset_code TEXT PRIMARY KEY,
    serial_number TEXT NOT NULL,
    asset_type TEXT NOT NULL,
    brand TEXT NOT NULL,
    model TEXT NOT NULL,
    specifications TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'Available'
        CHECK (status IN ('Available','Assigned','Recovered','Faulty','Retired')),
    assigned_to TEXT REFERENCES hd_users(employee_code),
    assigned_at TIMESTAMPTZ,
    assigned_by TEXT,
    recovered_at TIMESTAMPTZ,
    recovered_by TEXT,
    created_by TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX IF NOT EXISTS hd_assets_serial_uq ON hd_assets (LOWER(serial_number));
CREATE INDEX IF NOT EXISTS hd_assets_assigned_idx ON hd_assets (assigned_to);

CREATE TABLE IF NOT EXISTS hd_asset_history (
    id BIGSERIAL PRIMARY KEY,
    asset_code TEXT NOT NULL REFERENCES hd_assets(asset_code) ON UPDATE CASCADE,
    action TEXT NOT NULL,
    employee_code TEXT,
    previous_employee TEXT,
    remarks TEXT NOT NULL DEFAULT '',
    performed_by TEXT,
    action_date TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_asset_history_idx ON hd_asset_history (asset_code);

CREATE SEQUENCE IF NOT EXISTS hd_ticket_seq START 1;

CREATE TABLE IF NOT EXISTS hd_tickets (
    id TEXT PRIMARY KEY,
    issue_type TEXT NOT NULL,
    category TEXT NOT NULL,
    subcategory TEXT NOT NULL DEFAULT '',
    ticket_type TEXT NOT NULL DEFAULT 'INCIDENT',
    subject TEXT NOT NULL,
    description TEXT NOT NULL,
    priority TEXT NOT NULL DEFAULT 'Medium',
    status TEXT NOT NULL DEFAULT 'Open',
    assigned_team TEXT,
    assigned_to TEXT REFERENCES hd_users(employee_code),
    assignment_type TEXT NOT NULL DEFAULT '',
    raised_by TEXT NOT NULL REFERENCES hd_users(employee_code),
    asset_code TEXT REFERENCES hd_assets(asset_code) ON UPDATE CASCADE,
    work_location JSONB,
    requested_asset_type TEXT NOT NULL DEFAULT '',
    request_reason TEXT NOT NULL DEFAULT '',
    inventory_status TEXT NOT NULL DEFAULT '',
    allocated_asset_code TEXT,
    allocated_serial_number TEXT NOT NULL DEFAULT '',
    replacement_recommendation TEXT NOT NULL DEFAULT '',
    replacement_approved_by TEXT,
    replacement_approved_at TIMESTAMPTZ,
    replacement_approval_remarks TEXT NOT NULL DEFAULT '',
    escalation_status TEXT NOT NULL DEFAULT '',
    escalation_type TEXT NOT NULL DEFAULT '',
    escalation_reason TEXT NOT NULL DEFAULT '',
    escalated_by TEXT,
    escalated_at TIMESTAMPTZ,
    resolved_by TEXT,
    resolved_at TIMESTAMPTZ,
    resolution_remarks TEXT NOT NULL DEFAULT '',
    closed_by TEXT,
    closed_at TIMESTAMPTZ,
    reopened_by TEXT,
    reopened_at TIMESTAMPTZ,
    reopen_reason TEXT NOT NULL DEFAULT '',
    sla_due_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_tickets_raised_idx ON hd_tickets (raised_by);
CREATE INDEX IF NOT EXISTS hd_tickets_assigned_idx ON hd_tickets (assigned_to);
CREATE INDEX IF NOT EXISTS hd_tickets_team_idx ON hd_tickets (assigned_team, status);
CREATE INDEX IF NOT EXISTS hd_tickets_status_created_idx ON hd_tickets (status, created_at);

CREATE TABLE IF NOT EXISTS hd_ticket_activity (
    id BIGSERIAL PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES hd_tickets(id),
    action TEXT NOT NULL,
    title TEXT NOT NULL DEFAULT '',
    message TEXT NOT NULL DEFAULT '',
    actor TEXT,
    internal BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_activity_ticket_idx ON hd_ticket_activity (ticket_id);

CREATE TABLE IF NOT EXISTS hd_ticket_assignments (
    id BIGSERIAL PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES hd_tickets(id),
    assignment_type TEXT NOT NULL,
    previous_team TEXT,
    new_team TEXT,
    previous_engineer TEXT,
    new_engineer TEXT,
    assigned_by TEXT,
    reason TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_assign_ticket_idx ON hd_ticket_assignments (ticket_id);

CREATE TABLE IF NOT EXISTS hd_ticket_escalations (
    id BIGSERIAL PRIMARY KEY,
    ticket_id TEXT NOT NULL REFERENCES hd_tickets(id),
    type TEXT NOT NULL,
    escalated_by TEXT NOT NULL,
    escalated_to TEXT NOT NULL DEFAULT 'Admin',
    suggested_team TEXT,
    escalation_reason TEXT NOT NULL,
    previous_status TEXT NOT NULL DEFAULT '',
    new_status TEXT NOT NULL DEFAULT 'Pending',
    reviewed_by TEXT,
    review_remarks TEXT NOT NULL DEFAULT '',
    reviewed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_esc_ticket_idx ON hd_ticket_escalations (ticket_id);

CREATE TABLE IF NOT EXISTS hd_audit_log (
    id BIGSERIAL PRIMARY KEY,
    performed_by TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    previous_values JSONB NOT NULL DEFAULT '{}'::jsonb,
    new_values JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hd_email_log (
    id BIGSERIAL PRIMARY KEY,
    ticket_id TEXT NOT NULL DEFAULT '',
    recipient TEXT NOT NULL DEFAULT '',
    email_type TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT '',
    idempotency_key TEXT NOT NULL DEFAULT '',
    retry_count INT NOT NULL DEFAULT 0,
    sent_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hd_settings (
    id INT PRIMARY KEY CHECK (id = 1),
    data JSONB NOT NULL DEFAULT '{}'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hd_category_configs (
    id BIGSERIAL PRIMARY KEY,
    issue_type TEXT NOT NULL,
    category TEXT NOT NULL,
    subcategory TEXT NOT NULL,
    assigned_team TEXT NOT NULL CHECK (assigned_team IN ('SOC','NOC','Operations','Inventory')),
    default_priority TEXT NOT NULL DEFAULT 'Medium' CHECK (default_priority IN ('Critical','High','Medium','Low')),
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (category, subcategory)
);

CREATE TABLE IF NOT EXISTS hd_sla_policies (
    id INT PRIMARY KEY CHECK (id = 1),
    pending_threshold_hours INT NOT NULL DEFAULT 48 CHECK (pending_threshold_hours >= 1 AND pending_threshold_hours <= 8760),
    pending_statuses JSONB NOT NULL DEFAULT '["Open","Assigned","In Progress","On Hold","Awaiting Inventory"]'::jsonb,
    response_sla_hours JSONB NOT NULL DEFAULT '{"Critical":1,"High":4,"Medium":8,"Low":24}'::jsonb,
    resolution_sla_days JSONB NOT NULL DEFAULT '{"Critical":1,"High":3,"Medium":7,"Low":14}'::jsonb,
    updated_by TEXT NOT NULL DEFAULT 'SYSTEM',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS hd_chat_conversations (
    id TEXT PRIMARY KEY,
    employee_code TEXT NOT NULL REFERENCES hd_users(employee_code) ON DELETE CASCADE,
    title TEXT NOT NULL DEFAULT 'Support Session with Akshaydeep Shukla',
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','ticket_created','closed')),
    detected_issue_type TEXT NOT NULL DEFAULT '',
    detected_category TEXT NOT NULL DEFAULT '',
    detected_subcategory TEXT NOT NULL DEFAULT '',
    draft_ticket JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_ticket_id TEXT REFERENCES hd_tickets(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_chat_conv_emp_idx ON hd_chat_conversations (employee_code, updated_at DESC);

CREATE TABLE IF NOT EXISTS hd_chat_messages (
    id BIGSERIAL PRIMARY KEY,
    conversation_id TEXT NOT NULL REFERENCES hd_chat_conversations(id) ON DELETE CASCADE,
    sender TEXT NOT NULL CHECK (sender IN ('user','assistant')),
    content TEXT NOT NULL,
    metadata JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS hd_chat_msg_conv_idx ON hd_chat_messages (conversation_id, id ASC);
"""

MIGRATION_SQL = """
ALTER TABLE hd_users ADD COLUMN IF NOT EXISTS avatar_base64 TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS subcategory TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS ticket_type TEXT NOT NULL DEFAULT 'INCIDENT';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS requested_asset_type TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS request_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS inventory_status TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS allocated_asset_code TEXT;
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS allocated_serial_number TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS replacement_recommendation TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS replacement_approved_by TEXT;
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS replacement_approved_at TIMESTAMPTZ;
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS replacement_approval_remarks TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS reopened_by TEXT;
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ;
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS reopen_reason TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS closure_main_category TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS closure_subcategory TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS closure_issue_type TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS closure_issue_description TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS sla_category TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS sla_resolution_hours INT;
ALTER TABLE hd_tickets ADD COLUMN IF NOT EXISTS sla_warn_hours INT;

ALTER TABLE hd_email_log ADD COLUMN IF NOT EXISTS idempotency_key TEXT NOT NULL DEFAULT '';
ALTER TABLE hd_email_log ADD COLUMN IF NOT EXISTS retry_count INT NOT NULL DEFAULT 0;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_indexes
        WHERE indexname = 'hd_email_log_idem_uq'
    ) THEN
        CREATE UNIQUE INDEX hd_email_log_idem_uq
            ON hd_email_log (idempotency_key)
            WHERE idempotency_key <> '';
    END IF;
END $$;
"""


def _migrate_ticket_status_constraint(cur: Any) -> None:
    """Safely upgrade hd_tickets status CHECK constraint without touching other constraints."""
    cur.execute(
        "SELECT conname FROM pg_constraint "
        "WHERE conrelid = 'hd_tickets'::regclass AND contype = 'c' AND conname = 'hd_tickets_status_check'"
    )
    for r in cur.fetchall():
        cur.execute(f'ALTER TABLE hd_tickets DROP CONSTRAINT IF EXISTS "{r["conname"]}"')

    # Backfill unknown legacy statuses so the new constraint doesn't fail
    cur.execute(
        """
        UPDATE hd_tickets
        SET status = 'Open'
        WHERE status NOT IN ('Open','Assigned','In Progress','On Hold','Awaiting Inventory','Resolved','Closed')
        """
    )
    cur.execute(
        """
        ALTER TABLE hd_tickets
        ADD CONSTRAINT hd_tickets_status_check
        CHECK (status IN ('Open','Assigned','In Progress','On Hold','Awaiting Inventory','Resolved','Closed'))
        """
    )


def _migrate_hardware_category_configs(cur: Any) -> None:
    """Normalize legacy Hardware dropdown values without deleting historical tickets.

    The migration runs only while known legacy labels are still active (or canonical
    labels have the old routing), so it does not overwrite later admin edits on every
    application restart.
    """
    cur.execute(
        """
        SELECT EXISTS (
            SELECT 1
            FROM hd_category_configs
            WHERE LOWER(category) = 'hardware' AND is_active = TRUE
              AND (
                LOWER(subcategory) IN (
                    'laptop/desktop', 'keyboard', 'mouse', 'battery', 'charger/adapter',
                    'other', 'laptop hardware issue', 'desktop hardware issue',
                    'monitor / display', 'keyboard / mouse', 'charger / battery'
                )
              )
        ) AS needs_migration
        """
    )
    check = cur.fetchone()
    if not check or not check.get("needs_migration"):
        return

    # Deactivate only known obsolete labels; historical tickets remain untouched.
    cur.execute(
        """
        UPDATE hd_category_configs
        SET is_active = FALSE, updated_at = NOW()
        WHERE LOWER(category) = 'hardware'
          AND LOWER(subcategory) IN (
            'laptop/desktop', 'keyboard', 'mouse', 'battery', 'charger/adapter',
            'other', 'laptop hardware issue', 'desktop hardware issue',
            'monitor / display', 'keyboard / mouse', 'charger / battery'
          )
        """
    )

    canonical = [
        ("Laptop/Desktop Hardware Issue", "Operations", "Medium"),
        ("Keyboard/Mouse", "Operations", "Medium"),
        ("Monitor/Display", "Operations", "Medium"),
        ("Battery/Charger", "Operations", "Medium"),
        ("Printer", "Operations", "Medium"),
        ("USB/Peripheral", "Operations", "Medium"),
        ("Other Hardware Issue", "Operations", "Medium"),
        ("Laptop Replacement Request", "Inventory", "Low"),
    ]
    for subcategory, team, priority in canonical:
        cur.execute(
            """
            INSERT INTO hd_category_configs
                (issue_type, category, subcategory, assigned_team, default_priority, is_active)
            VALUES ('Hardware', 'Hardware', %s, %s, %s, TRUE)
            ON CONFLICT (category, subcategory) DO UPDATE SET
                issue_type = EXCLUDED.issue_type,
                assigned_team = EXCLUDED.assigned_team,
                default_priority = EXCLUDED.default_priority,
                is_active = TRUE,
                updated_at = NOW()
            """,
            (subcategory, team, priority),
        )


def init_db() -> None:
    with db() as cur:
        cur.execute(SCHEMA_SQL)
        cur.execute(MIGRATION_SQL)
        _migrate_ticket_status_constraint(cur)

        cur.execute(
            """
            INSERT INTO hd_sla_policies (id, pending_threshold_hours, pending_statuses, updated_by)
            VALUES (1, %s, %s, 'SYSTEM')
            ON CONFLICT (id) DO NOTHING
            """,
            (DEFAULT_PENDING_THRESHOLD_HOURS, Json(DEFAULT_PENDING_STATUSES)),
        )

        for rule in DEFAULT_CATEGORY_RULES:
            cur.execute(
                """
                INSERT INTO hd_category_configs (issue_type, category, subcategory, assigned_team, default_priority)
                VALUES (%s, %s, %s, %s, %s)
                ON CONFLICT (category, subcategory) DO NOTHING
                """,
                (rule["issue_type"], rule["category"], rule["subcategory"], rule["team"], rule["priority"]),
            )

        _migrate_hardware_category_configs(cur)

        cur.execute("SELECT 1 FROM hd_users WHERE role = 'admin' LIMIT 1")
        if cur.fetchone():
            return
        pw = ADMIN_PASSWORD
        if not pw:
            if IS_PRODUCTION:
                raise RuntimeError("No admin account exists. Set HELPDESK_ADMIN_PASSWORD to create the first admin.")
            pw = "admin"
            print("[WARNING] Bootstrapping admin ADMIN / admin (development only). Change it immediately.")
        elif IS_PRODUCTION and len(pw) < 10:
            raise RuntimeError("HELPDESK_ADMIN_PASSWORD must be at least 10 characters in production")
        salt, digest = hash_password(pw)
        cur.execute(
            "INSERT INTO hd_users (employee_code, full_name, email, role, admin_type, password_salt, password_hash, force_change) "
            "VALUES ('ADMIN', 'System Administrator', %s, 'admin', 'operations_inventory_admin', %s, %s, TRUE)",
            (ADMIN_EMAIL, salt, digest),
        )
        print("[INFO] First admin account 'ADMIN' created.")


# ---------------------------------------------------------------------------
# Users, permissions, sessions
# ---------------------------------------------------------------------------
USER_FIELDS = (
    "employee_code", "full_name", "email", "phone", "role", "team", "admin_type", "designation", "department", "force_change",
    "reporting_manager", "office_location", "is_active", "created_at", "updated_at", "deactivated_at",
)


def public_user(row: dict) -> dict[str, Any]:
    return {k: jv(row.get(k)) for k in USER_FIELDS}


def permissions_for(u: dict) -> set[str]:
    role = u["role"]
    if role == "user":
        return {"tickets.create", "tickets.view_own", "assets.view_own", "chatbot.use"}
    if role == "engineer":
        p = {
            "tickets.view_all",
            "tickets.self_assign",
            "tickets.update_status",
            "tickets.remark",
            "tickets.resolve",
            "tickets.close",
            "tickets.escalate",
            "chatbot.use",
        }
        if u.get("team") == "Inventory":
            p.add("tickets.inventory_process")
        if u.get("team") in ("Operations", "Inventory"):
            p.add("tickets.transfer")
        return p
    p = {
        "tickets.view_all",
        "tickets.assign",
        "tickets.transfer",
        "tickets.manage_escalations",
        "tickets.change_priority",
        "tickets.update_status",
        "tickets.remark",
        "tickets.resolve",
        "tickets.close",
        "tickets.reopen",
        "tickets.approve_replacement",
        "tickets.inventory_process",
        "analytics.view",
        "workload.view",
        "chatbot.use",
    }
    if u.get("admin_type") == "operations_inventory_admin":
        p |= {
            "users.manage",
            "users.create_admin",
            "assets.manage",
            "analytics.assets",
            "audit.view",
            "emails.view",
            "settings.manage",
            "sla.manage",
            "categories.manage",
        }
    return p


def scope_for(u: dict) -> dict[str, Any]:
    if u["role"] == "engineer":
        t = u.get("team")
        transfer = {"Operations": ["SOC", "NOC", "Inventory"], "Inventory": ["SOC", "NOC", "Operations"]}.get(t, [])
        return {"team": t, "assign_teams": [], "transfer_teams": transfer}
    if u["role"] == "admin":
        teams = (
            TEAMS[:]
            if u.get("admin_type") == "operations_inventory_admin"
            else (["SOC", "NOC"] if u.get("admin_type") == "soc_noc_admin" else [])
        )
        return {"team": u.get("team"), "assign_teams": teams, "transfer_teams": teams}
    return {"team": None, "assign_teams": [], "transfer_teams": []}


def current_user(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Not authenticated")
    token = authorization[7:].strip()
    if not token or len(token) > 200:
        raise HTTPException(401, "Not authenticated")
    with db() as cur:
        cur.execute(
            "SELECT u.* FROM hd_sessions s JOIN hd_users u ON u.employee_code = s.employee_code "
            "WHERE s.token_hash = %s AND s.expires_at > NOW() AND u.is_active",
            (_sha(token),),
        )
        row = cur.fetchone()
    if not row:
        raise HTTPException(401, "Session expired")
    me = public_user(row)
    me["_perms"] = permissions_for(me)
    me["_scope"] = scope_for(me)
    return me


def require_perm(*perms: str):
    def dep(u: dict = Depends(current_user)) -> dict[str, Any]:
        if not all(p in u["_perms"] for p in perms):
            raise HTTPException(403, "You do not have permission to do that.")
        return u

    return dep


def _need(u: dict, perm: str) -> None:
    if perm not in u["_perms"]:
        raise HTTPException(403, "You do not have permission to do that.")


# ---------------------------------------------------------------------------
# Login throttling (per-process; production must use single worker or Redis)
# ---------------------------------------------------------------------------
_FAILS: dict[str, list[float]] = defaultdict(list)
_FAIL_LOCK = threading.Lock()
_FAIL_LAST_SWEEP = time.time()


def _sweep_fails(now: float) -> None:
    global _FAIL_LAST_SWEEP
    if now - _FAIL_LAST_SWEEP < 60:
        return
    _FAIL_LAST_SWEEP = now
    cutoff = now - LOGIN_WINDOW_SECONDS
    stale = [k for k, ts in _FAILS.items() if not ts or ts[-1] < cutoff]
    for k in stale:
        _FAILS.pop(k, None)


def _recent_fails(key: str) -> int:
    cutoff = time.time() - LOGIN_WINDOW_SECONDS
    with _FAIL_LOCK:
        _sweep_fails(time.time())
        _FAILS[key] = [t for t in _FAILS[key] if t > cutoff]
        return len(_FAILS[key])


def _record_fail(key: str) -> None:
    with _FAIL_LOCK:
        _FAILS[key].append(time.time())


def _clear_fails(key: str) -> None:
    with _FAIL_LOCK:
        _FAILS.pop(key, None)


# ---------------------------------------------------------------------------
# Audit & email helpers
# ---------------------------------------------------------------------------
def _audit(
    cur: Any, action: str, actor: str, ttype: str, tid: Any, prev: dict | None = None, new: dict | None = None
) -> None:
    dumps = lambda o: json.dumps(o, default=str)  # noqa: E731
    cur.execute(
        "INSERT INTO hd_audit_log (performed_by, action, target_type, target_id, previous_values, new_values) "
        "VALUES (%s, %s, %s, %s, %s, %s)",
        (actor, action, ttype, str(tid), Json(prev or {}, dumps=dumps), Json(new or {}, dumps=dumps)),
    )


def _one_line(s: Any, limit: int = 200) -> str:
    return re.sub(r"[\r\n\t]+", " ", str(s or "")).strip()[:limit]


_SMTP_CACHE: dict[str, Any] = {"data": None, "expires": 0.0}
_SMTP_CACHE_LOCK = threading.Lock()
_SMTP_CACHE_TTL = 30.0


def _get_smtp_config() -> dict[str, Any]:
    base = {
        "host": SMTP_HOST,
        "port": SMTP_PORT,
        "username": SMTP_USERNAME,
        "password": SMTP_PASSWORD,
        "from_email": SMTP_FROM_EMAIL or SMTP_USERNAME,
        "use_tls": SMTP_USE_TLS,
        "enabled": TICKET_EMAIL_ENABLED,
        "max_retries": SMTP_MAX_RETRIES,
    }
    now = time.time()
    with _SMTP_CACHE_LOCK:
        if _SMTP_CACHE["data"] is not None and _SMTP_CACHE["expires"] > now:
            return {**base, **_SMTP_CACHE["data"]}
    try:
        with db() as cur:
            cur.execute("SELECT data FROM hd_settings WHERE id = 1")
            row = cur.fetchone()
        overrides: dict[str, Any] = {}
        if row and isinstance(row["data"], dict):
            s = row["data"]
            if s.get("smtp_host"):
                overrides["host"] = str(s["smtp_host"]).strip()
            if s.get("smtp_port"):
                overrides["port"] = int(s["smtp_port"])
            if s.get("smtp_username"):
                overrides["username"] = str(s["smtp_username"]).strip()
            if s.get("smtp_password"):
                overrides["password"] = str(s["smtp_password"])
            if s.get("smtp_from_email"):
                overrides["from_email"] = str(s["smtp_from_email"]).strip()
            if "smtp_use_tls" in s:
                overrides["use_tls"] = bool(s["smtp_use_tls"])
            if "ticket_email_enabled" in s:
                overrides["enabled"] = bool(s["ticket_email_enabled"])
        with _SMTP_CACHE_LOCK:
            _SMTP_CACHE["data"] = overrides
            _SMTP_CACHE["expires"] = now + _SMTP_CACHE_TTL
        return {**base, **overrides}
    except Exception:
        return base


def _smtp_send_once(cfg: dict[str, Any], to: str, subject: str, body: str) -> tuple[bool, str]:
    msg = EmailMessage()
    msg["Subject"] = _one_line(subject)
    msg["From"] = cfg["from_email"]
    msg["To"] = to
    msg.set_content(body)
    try:
        with smtplib.SMTP(cfg["host"], cfg["port"], timeout=15) as server:
            if cfg["use_tls"]:
                server.ehlo()
                server.starttls(context=ssl.create_default_context())
                server.ehlo()
            if cfg["username"]:
                server.login(cfg["username"], cfg["password"])
            server.send_message(msg)
        return True, ""
    except Exception as exc:  # noqa: BLE001
        return False, f"{type(exc).__name__}: {str(exc)[:200]}"


def _smtp_send_with_retry(cfg: dict[str, Any], to: str, subject: str, body: str) -> tuple[bool, str, int]:
    max_retries = max(1, int(cfg.get("max_retries", 3)))
    last_err = ""
    for attempt in range(1, max_retries + 1):
        ok, err = _smtp_send_once(cfg, to, subject, body)
        if ok:
            return True, "", attempt - 1
        last_err = err
        if attempt < max_retries:
            time.sleep(min(2.0, 0.25 * (2 ** (attempt - 1))))
    return False, last_err, max_retries


def _deliver_email(
    to: str,
    subject: str,
    body: str,
    etype: str,
    ticket_id: str = "",
    idempotency_key: str = "",
) -> None:
    """
    Runs in a background task. Claims the idempotency key FIRST via ON CONFLICT DO NOTHING
    to prevent duplicate concurrent sends; then performs delivery and updates the log row.
    """
    to = (to or "").strip()
    idem = (idempotency_key or "").strip()[:160]
    stored_body = "[redacted]" if etype == "password_reset" else body[:5000]

    try:
        # Claim
        with db() as cur:
            if idem:
                cur.execute(
                    """
                    INSERT INTO hd_email_log
                        (ticket_id, recipient, email_type, subject, body, status, error_message, idempotency_key, retry_count)
                    VALUES (%s, %s, %s, %s, %s, 'Sending', '', %s, 0)
                    ON CONFLICT (idempotency_key) WHERE idempotency_key <> '' DO NOTHING
                    RETURNING id
                    """,
                    (ticket_id, to[:254], etype, _one_line(subject), body[:5000], idem),
                )
                claimed = cur.fetchone()
                if not claimed:
                    return  # already sent by another worker
                log_id = claimed["id"]
            else:
                cur.execute(
                    """
                    INSERT INTO hd_email_log
                        (ticket_id, recipient, email_type, subject, body, status, error_message, idempotency_key, retry_count)
                    VALUES (%s, %s, %s, %s, %s, 'Sending', '', '', 0)
                    RETURNING id
                    """,
                    (ticket_id, to[:254], etype, _one_line(subject), body[:5000]),
                )
                log_id = cur.fetchone()["id"]

        status, err, retries = "Skipped", "", 0
        cfg = _get_smtp_config()
        if not to or not SIMPLE_EMAIL_RE.match(to) or to.lower().endswith("@placeholder.local"):
            err = "No valid recipient address"
        elif not cfg["enabled"]:
            err = "Email notifications disabled"
        elif not cfg["host"] or not cfg["from_email"]:
            err = "SMTP is not configured"
        else:
            ok, err, retries = _smtp_send_with_retry(cfg, to, subject, body)
            status = "Delivered" if ok else "Failed"

        with db() as cur:
            cur.execute(
                "UPDATE hd_email_log SET status=%s, error_message=%s, retry_count=%s, sent_at=NOW() WHERE id=%s",
                (status, err[:500], retries, log_id),
            )
    except Exception as exc:  # noqa: BLE001
        print(f"[email-log] background email error: {exc}")


def _notify(
    bg: BackgroundTasks,
    to: str,
    subject: str,
    body: str,
    etype: str,
    ticket_id: str = "",
    idempotency_key: str = "",
) -> None:
    if not to:
        return
    bg.add_task(_deliver_email, to, subject, body, etype, ticket_id, idempotency_key)


def _email_of(cur: Any, code: str | None) -> str:
    if not code:
        return ""
    cur.execute("SELECT email FROM hd_users WHERE employee_code = %s", (code,))
    r = cur.fetchone()
    return r["email"] if r else ""


def _inventory_team_emails(cur: Any) -> list[str]:
    cur.execute(
        """
        SELECT DISTINCT LOWER(email) AS email
        FROM hd_users
        WHERE is_active
          AND email <> ''
          AND (
              (role = 'engineer' AND team = 'Inventory')
              OR (role = 'admin' AND admin_type = 'operations_inventory_admin')
          )
        """
    )
    return [r["email"] for r in cur.fetchall() if r.get("email")]


# ---------------------------------------------------------------------------
# SLA Policy & Overdue metrics
# ---------------------------------------------------------------------------
def _get_sla_policy(cur: Any) -> dict[str, Any]:
    cur.execute("SELECT * FROM hd_sla_policies WHERE id = 1")
    row = cur.fetchone()
    if not row:
        return {
            "pending_threshold_hours": DEFAULT_PENDING_THRESHOLD_HOURS,
            "pending_statuses": DEFAULT_PENDING_STATUSES[:],
            "response_sla_hours": {"Critical": 1, "High": 4, "Medium": 8, "Low": 24},
            "resolution_sla_days": {"Critical": 1, "High": 3, "Medium": 7, "Low": 14},
            "updated_by": "SYSTEM",
            "updated_at": None,
        }
    return {
        "pending_threshold_hours": int(row["pending_threshold_hours"]),
        "pending_statuses": list(row["pending_statuses"] or DEFAULT_PENDING_STATUSES),
        "response_sla_hours": dict(row["response_sla_hours"] or {"Critical": 1, "High": 4, "Medium": 8, "Low": 24}),
        "resolution_sla_days": dict(row["resolution_sla_days"] or {"Critical": 1, "High": 3, "Medium": 7, "Low": 14}),
        "updated_by": row["updated_by"],
        "updated_at": jv(row["updated_at"]),
    }


def compute_overdue_metrics(
    created_at: Any,
    status: str,
    policy: dict[str, Any],
    now: datetime | None = None,
) -> tuple[bool, float, float]:
    now_dt = now or datetime.now(timezone.utc)
    if isinstance(created_at, str):
        created_dt = datetime.fromisoformat(created_at.replace("Z", "+00:00"))
    elif isinstance(created_at, datetime):
        created_dt = created_at if created_at.tzinfo else created_at.replace(tzinfo=timezone.utc)
    else:
        return False, 0.0, 0.0

    age_hours = max(0.0, (now_dt - created_dt).total_seconds() / 3600.0)
    threshold = float(policy.get("pending_threshold_hours", DEFAULT_PENDING_THRESHOLD_HOURS))
    pending_statuses = set(policy.get("pending_statuses") or DEFAULT_PENDING_STATUSES)

    if status in ("Resolved", "Closed") or status not in pending_statuses:
        return False, 0.0, round(age_hours, 2)

    if age_hours > threshold:
        return True, round(age_hours - threshold, 2), round(age_hours, 2)
    return False, 0.0, round(age_hours, 2)

def _resolve_sla(cur: Any, issue_type: str, subcategory: str) -> dict[str, Any] | None:
    """Ticket type -> SLA category via admin rules; falls back to the default SLA category."""
    it = (issue_type or "").split("/", 1)[0].strip()
    cur.execute(
        """
        SELECT c.id, c.name, c.resolution_hours, c.warn_hours
        FROM hd_sla_rules r JOIN hd_sla_categories c ON c.id = r.sla_id
        WHERE LOWER(r.issue_type) = LOWER(%s) AND LOWER(r.category) = LOWER(%s)
          AND c.is_active AND NOT c.is_deleted
        LIMIT 1
        """,
        (it, (subcategory or "").strip()),
    )
    row = cur.fetchone()
    if row:
        return row
    cur.execute(
        "SELECT id, name, resolution_hours, warn_hours FROM hd_sla_categories "
        "WHERE is_default AND is_active AND NOT is_deleted LIMIT 1"
    )
    return cur.fetchone()


def _sla_config(cur: Any) -> dict[str, Any]:
    cur.execute(
        "SELECT id, name, resolution_hours, warn_hours, is_active, is_default FROM hd_sla_categories "
        "WHERE NOT is_deleted ORDER BY resolution_hours, name"
    )
    cats = cur.fetchall()
    cur.execute("SELECT issue_type, category, sla_id FROM hd_sla_rules ORDER BY issue_type, category")
    rules = cur.fetchall()
    default_id = next((c["id"] for c in cats if c["is_default"]), "")
    return {
        "categories": [{k: v for k, v in c.items() if k != "is_default"} for c in cats],
        "rules": [dict(r) for r in rules],
        "default_sla_id": default_id,
    }


# ---------------------------------------------------------------------------
# Category resolution
# ---------------------------------------------------------------------------
def _validate_meaningful_description(text: str, label: str = "Description") -> None:
    cleaned = re.sub(r"\s+", " ", (text or "").strip())
    if len(cleaned) < 25:
        raise HTTPException(
            422,
            f"{label} for 'Other' must be meaningful (at least 25 characters describing the issue or request).",
        )
    words = [w.lower() for w in re.findall(r"[A-Za-z0-9]{2,}", cleaned)]
    if len(words) < 4 or len(set(words)) < 3:
        raise HTTPException(
            422,
            f"{label} for 'Other' must provide clear details (at least 4 descriptive words).",
        )


def _resolve_category_routing(
    cur: Any,
    issue_type: str,
    category: str,
    subcategory: str = "",
) -> tuple[str, str, str, str, str]:
    it = (issue_type or "").strip()
    cat = (category or "").strip()
    sub = (subcategory or "").strip()
    it_l, cat_l, sub_l = it.lower(), cat.lower(), sub.lower()

    # 1. Exact (category, subcategory) match
    if sub_l:
        cur.execute(
            """
            SELECT issue_type, category, subcategory, assigned_team, default_priority
            FROM hd_category_configs
            WHERE is_active AND LOWER(category) = %s AND LOWER(subcategory) = %s
            LIMIT 1
            """,
            (cat_l, sub_l),
        )
        r = cur.fetchone()
        if r:
            return r["issue_type"], r["category"], r["subcategory"], r["assigned_team"], r["default_priority"]

    # 2. (issue_type, subcategory) match
    if sub_l:
        cur.execute(
            """
            SELECT issue_type, category, subcategory, assigned_team, default_priority
            FROM hd_category_configs
            WHERE is_active AND LOWER(issue_type) = %s AND LOWER(subcategory) = %s
            LIMIT 1
            """,
            (it_l, sub_l),
        )
        r = cur.fetchone()
        if r:
            return r["issue_type"], r["category"], r["subcategory"], r["assigned_team"], r["default_priority"]

    # 3. Caller passed subcategory in `category` field (e.g. category="Keyboard", subcategory="")
    if cat_l:
        cur.execute(
            """
            SELECT issue_type, category, subcategory, assigned_team, default_priority
            FROM hd_category_configs
            WHERE is_active
              AND LOWER(issue_type) = %s
              AND (LOWER(subcategory) = %s OR LOWER(category) = %s)
            ORDER BY CASE WHEN LOWER(subcategory) = %s THEN 0 ELSE 1 END
            LIMIT 1
            """,
            (it_l, cat_l, cat_l, cat_l),
        )
        r = cur.fetchone()
        if r:
            return r["issue_type"], r["category"], r["subcategory"], r["assigned_team"], r["default_priority"]

    # 4. VoIP / CCTV shorthand
    if it_l in ("voip", "voip/ip phone") or cat_l in ("voip", "voip/ip phone"):
        return "Network/NOC", "Network/NOC", "VoIP/IP Phone", "NOC", "Medium"
    if it_l in ("cctv", "cctv/camera") or cat_l in ("cctv", "cctv/camera"):
        return "Network/NOC", "Network/NOC", "CCTV/Camera", "NOC", "Medium"

    # 5. Legacy lookup (case-insensitive)
    legacy_team = LEGACY_CATEGORY_INDEX.get((it_l, cat_l))
    if legacy_team:
        prio = CATEGORY_PRIORITY.get(cat) or ISSUE_PRIORITY.get(it, "Medium")
        return it, cat, sub, legacy_team, prio

    raise HTTPException(400, f"Invalid category/subcategory ({it} / {cat}" + (f" / {sub}" if sub else "") + ")")


# ---------------------------------------------------------------------------
# Pydantic schemas
# ---------------------------------------------------------------------------
def _blank_to_none(v: Any) -> Any:
    return None if isinstance(v, str) and not v.strip() else v


class VerifyRequest(BaseModel):
    employee_code: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class ForgotRequest(BaseModel):
    email: str = Field(min_length=3, max_length=254)


class ResetRequest(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def _pw(cls, v: str) -> str:
        return check_password_policy(v)


class ChangePasswordRequest(BaseModel):
    current_password: str = Field(min_length=1, max_length=256)
    new_password: str

    @field_validator("new_password")
    @classmethod
    def _pw(cls, v: str) -> str:
        return check_password_policy(v)


_AVATAR_RE = re.compile(r"^data:image/(?:png|jpeg|webp);base64,[A-Za-z0-9+/]+=*$")
AVATAR_MAX_CHARS = 150_000
_PHONE_RE = re.compile(r"^[0-9+()\-\s.]{0,30}$")


class ProfilePatch(BaseModel):
    """Fields a user may change on their OWN profile (never role/team/email/code)."""

    full_name: str | None = Field(default=None, min_length=1, max_length=80)
    phone: str | None = Field(default=None, max_length=30)
    designation: str | None = Field(default=None, max_length=60)
    department: str | None = Field(default=None, max_length=60)
    office_location: str | None = Field(default=None, max_length=60)

    @field_validator("full_name", "phone", "designation", "department")
    @classmethod
    def _strip(cls, v: str | None) -> str | None:
        return v.strip() if v is not None else v

    @field_validator("full_name")
    @classmethod
    def _name(cls, v: str | None) -> str | None:
        if v is not None and not v:
            raise ValueError("Full name is required")
        return v

    @field_validator("phone")
    @classmethod
    def _phone(cls, v: str | None) -> str | None:
        if v is not None and not _PHONE_RE.match(v):
            raise ValueError("Phone may contain only digits, spaces and + ( ) - .")
        return v

    @field_validator("office_location")
    @classmethod
    def _loc(cls, v: str | None) -> str | None:
        if v is not None and v not in USER_LOCATIONS:
            raise ValueError("Invalid office location")
        return v


class AvatarBody(BaseModel):
    avatar_base64: str = Field(min_length=30, max_length=AVATAR_MAX_CHARS)

    @field_validator("avatar_base64")
    @classmethod
    def _img(cls, v: str) -> str:
        if not _AVATAR_RE.match(v):
            raise ValueError("Photo must be a PNG, JPEG or WEBP image")
        return v


class AdminResetBody(BaseModel):
    new_password: str | None = None

    @field_validator("new_password")
    @classmethod
    def _pw(cls, v: str | None) -> str | None:
        return check_password_policy(v) if v else None


def _temp_password() -> str:
    pool = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789"
    while True:
        pw = "".join(secrets.choice(pool) for _ in range(12))
        if re.search(r"[A-Za-z]", pw) and re.search(r"[0-9]", pw):
            return pw


class UserCreate(BaseModel):
    employee_code: str
    full_name: str = Field(min_length=1, max_length=80)
    email: EmailStr
    password: str
    role: Literal["user", "engineer", "admin"] = "user"
    team: str | None = None
    admin_type: str | None = None
    designation: str = Field(default="", max_length=60)
    department: str = Field(default="", max_length=60)
    reporting_manager: str = Field(default="", max_length=32)
    office_location: str = Field(default="", max_length=60)
    phone: str = Field(default="", max_length=30)

    @field_validator("employee_code")
    @classmethod
    def _code(cls, v: str) -> str:
        v = v.strip().upper()
        if not EMP_CODE_RE.match(v):
            raise ValueError("Employee code must be 2-32 characters: A-Z, 0-9, _ or -")
        return v

    @field_validator("password")
    @classmethod
    def _pw(cls, v: str) -> str:
        return check_password_policy(v)

    @field_validator("team", "admin_type", mode="before")
    @classmethod
    def _none(cls, v: Any) -> Any:
        return _blank_to_none(v)

    @field_validator("reporting_manager")
    @classmethod
    def _mgr(cls, v: str) -> str:
        v = v.strip().upper()
        if v and not EMP_CODE_RE.match(v):
            raise ValueError("Reporting manager must be a valid employee code")
        return v

    @field_validator("office_location")
    @classmethod
    def _loc(cls, v: str) -> str:
        if v not in USER_LOCATIONS:
            raise ValueError("Invalid office location")
        return v

    @field_validator("full_name")
    @classmethod
    def _name(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Full name is required")
        return v


class UserPatch(BaseModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=80)
    email: EmailStr | None = None
    phone: str | None = Field(default=None, max_length=30)
    role: Literal["user", "engineer", "admin"] | None = None
    team: str | None = None
    admin_type: str | None = None
    designation: str | None = Field(default=None, max_length=60)
    department: str | None = Field(default=None, max_length=60)
    reporting_manager: str | None = Field(default=None, max_length=32)
    office_location: str | None = Field(default=None, max_length=60)

    @field_validator("team", "admin_type", mode="before")
    @classmethod
    def _none(cls, v: Any) -> Any:
        return _blank_to_none(v)

    @field_validator("reporting_manager")
    @classmethod
    def _mgr(cls, v: str | None) -> str | None:
        if v is None:
            return v
        v = v.strip().upper()
        if v and not EMP_CODE_RE.match(v):
            raise ValueError("Reporting manager must be a valid employee code")
        return v

    @field_validator("office_location")
    @classmethod
    def _loc(cls, v: str | None) -> str | None:
        if v is not None and v not in USER_LOCATIONS:
            raise ValueError("Invalid office location")
        return v


class ReasonBody(BaseModel):
    reason: str = Field(min_length=5, max_length=300)


class WorkLocation(BaseModel):
    location: str
    floor: str = ""

    @model_validator(mode="after")
    def _check(self):
        if self.location not in WORK_LOCATIONS:
            raise ValueError("Invalid work location")
        self.floor = (self.floor or "").strip()
        if self.location == "Noida Head Office":
            if self.floor not in NOIDA_FLOORS:
                raise ValueError("Floor is required for Noida Head Office")
        else:
            self.floor = ""
        return self


class TicketCreate(BaseModel):
    ticket_type: Literal["INCIDENT", "NEW_ASSET_REQUEST", "REPLACEMENT_REQUEST"] = "INCIDENT"
    issue_type: str = Field(default="Other", min_length=1, max_length=60)
    category: str = Field(default="", max_length=80)
    subcategory: str = Field(default="", max_length=80)
    subject: str = Field(default="", max_length=120)
    description: str = Field(default="", max_length=2000)
    asset_code: str | None = Field(default=None, max_length=40)
    work_location: WorkLocation | None = None
    requested_asset: str | None = Field(default=None, max_length=40)
    reason: str = Field(default="", max_length=1000)

    @field_validator("issue_type", "category", "subcategory", "subject", "description", "reason")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()

    @field_validator("asset_code", "requested_asset", mode="before")
    @classmethod
    def _clean_opt(cls, v: Any) -> Any:
        v = _blank_to_none(v)
        return v.strip() if isinstance(v, str) else v

    @model_validator(mode="after")
    def _validate_ticket(self):
        if self.asset_code:
            self.asset_code = self.asset_code.upper()
        if self.ticket_type == "NEW_ASSET_REQUEST" or self.issue_type.upper() == "INVENTORY" or self.category.upper() == "INVENTORY":
            self.ticket_type = "NEW_ASSET_REQUEST"
            req_asset = (self.requested_asset or self.subcategory or "").strip()
            if not req_asset or len(req_asset) > 40:
                raise ValueError("Requested asset type is required (maximum 40 characters)")
            self.requested_asset = req_asset
            reason = (self.reason or self.description or "").strip()
            if len(reason) < 10:
                raise ValueError("Reason for request is mandatory (minimum 10 characters)")
            self.reason = reason
            self.issue_type = "INVENTORY"
            self.category = "INVENTORY"
            self.subcategory = req_asset
            if not self.subject:
                self.subject = f"New Asset Request: {req_asset}"
            if not self.description:
                self.description = reason
        else:
            if not self.category:
                raise ValueError("Category is required")
            if len(self.subject) < 3:
                raise ValueError("Subject must be at least 3 characters")
            if len(self.description) < 10:
                raise ValueError("Description must be at least 10 characters")
        return self


class NewAssetRequestCreate(BaseModel):
    requested_asset: str = Field(min_length=1, max_length=40)
    reason: str = Field(min_length=10, max_length=1000)
    description: str = Field(default="", max_length=2000)
    work_location: WorkLocation | None = None

    @field_validator("requested_asset")
    @classmethod
    def _asset_type(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Requested asset type is required")
        return v

    @field_validator("reason", "description")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()


class AssignBody(BaseModel):
    team: str
    engineer_code: str = Field(min_length=1, max_length=64)
    reason: str = Field(default="", max_length=1000)


class TransferBody(BaseModel):
    team: str
    reason: str = Field(min_length=10, max_length=1000)


class EscalateBody(BaseModel):
    type: Literal["escalation", "reassignment_request"] = "escalation"
    suggested_team: str | None = None
    reason: str = Field(min_length=10, max_length=1000)

    @field_validator("suggested_team", mode="before")
    @classmethod
    def _none(cls, v: Any) -> Any:
        return _blank_to_none(v)


class ReviewBody(BaseModel):
    decision: Literal["Reviewed", "Rejected"]
    remarks: str = Field(min_length=5, max_length=1000)


class StatusBody(BaseModel):
    status: Literal["Open", "Assigned", "In Progress", "On Hold", "Awaiting Inventory"]
    remarks: str = Field(default="", max_length=1000)


class PriorityBody(BaseModel):
    priority: Literal["Critical", "High", "Medium", "Low"]
    reason: str = Field(default="", max_length=1000)


class RemarkBody(BaseModel):
    remark: str = Field(min_length=3, max_length=1000)


class ResolveBody(BaseModel):
    resolution_remarks: str = Field(min_length=10, max_length=2000)


class CloseBody(BaseModel):
    main_category: str = Field(min_length=2, max_length=80)
    subcategory: str = Field(min_length=2, max_length=100)
    specific_issue_type: str = Field(min_length=2, max_length=100)
    issue_description: str = Field(min_length=10, max_length=2000)
    remarks: str = Field(default="", max_length=2000)
    resolution_remarks: str = Field(min_length=10, max_length=2000)

    @field_validator("main_category", "subcategory", "specific_issue_type", "issue_description", "remarks", "resolution_remarks")
    @classmethod
    def _trim_closure_fields(cls, value: str) -> str:
        return value.strip()

    @field_validator("main_category")
    @classmethod
    def _valid_closure_category(cls, value: str) -> str:
        allowed = {"Hardware", "Software", "Network", "Security / SOC", "Inventory", "IT Infrastructure", "Other"}
        match = next((item for item in allowed if item.casefold() == value.strip().casefold()), None)
        if not match:
            raise ValueError("Unsupported closure main category")
        return match


class ReopenBody(BaseModel):
    reason: str = Field(min_length=5, max_length=1000)


class InventoryUpdateBody(BaseModel):
    status: Literal["Open", "Assigned", "In Progress", "On Hold", "Awaiting Inventory"] | None = None
    availability: Literal["available", "unavailable", "pending_check"] | None = None
    asset_code: str | None = Field(default=None, max_length=40)
    serial_number: str | None = Field(default=None, max_length=60)
    assign_asset: bool = False
    remarks: str = Field(default="", max_length=1500)
    replacement_action: Literal[
        "recommend_repair",
        "recommend_replacement",
        "approve_replacement",
        "reject_replacement",
    ] | None = None
    replacement_remarks: str = Field(default="", max_length=1500)

    @field_validator("asset_code", "serial_number", mode="before")
    @classmethod
    def _opt_str(cls, v: Any) -> Any:
        v = _blank_to_none(v)
        return v.strip() if isinstance(v, str) else v


class SlaCategoryIn(BaseModel):
    id: str = Field(min_length=1, max_length=60, pattern=r"^[A-Za-z0-9_\-]+$")
    name: str = Field(min_length=2, max_length=30)
    resolution_hours: int = Field(ge=1, le=8760)
    warn_hours: int = Field(ge=0, le=8760)
    is_active: bool = True

    @model_validator(mode="after")
    def _warn(self):
        self.name = self.name.strip()
        if len(self.name) < 2:
            raise ValueError("SLA name must be at least 2 characters")
        if self.warn_hours >= self.resolution_hours:
            raise ValueError(f"{self.name}: at-risk window must be smaller than resolution time")
        return self


class SlaRuleIn(BaseModel):
    issue_type: str = Field(min_length=1, max_length=60)
    category: str = Field(min_length=1, max_length=80)
    sla_id: str = Field(min_length=1, max_length=60)


class SlaPolicyUpdate(BaseModel):
    pending_threshold_hours: int | None = Field(default=None, ge=1, le=8760)
    pending_statuses: list[str] | None = None
    response_sla_hours: dict[str, int] | None = None
    resolution_sla_days: dict[str, int] | None = None
    categories: list[SlaCategoryIn] | None = Field(default=None, max_length=12)
    rules: list[SlaRuleIn] | None = Field(default=None, max_length=500)
    default_sla_id: str | None = Field(default=None, max_length=60)
    apply_to_open_tickets: bool = False

    @field_validator("pending_statuses")
    @classmethod
    def _statuses(cls, v: list[str] | None) -> list[str] | None:
        if v is None:
            return v
        cleaned = [s.strip() for s in v if s.strip()]
        if not cleaned:
            raise ValueError("pending_statuses cannot be empty")
        for s in cleaned:
            if s in ("Resolved", "Closed"):
                raise ValueError("Resolved and Closed cannot be configured as pending overdue statuses")
            if s not in ALL_TICKET_STATUSES:
                raise ValueError(f"Unknown ticket status: {s}")
        return cleaned
    
class CategoryRuleBody(BaseModel):
    issue_type: str = Field(min_length=1, max_length=60)
    category: str = Field(min_length=1, max_length=80)
    subcategory: str = Field(min_length=1, max_length=80)
    assigned_team: Literal["SOC", "NOC", "Operations", "Inventory"]
    default_priority: Literal["Critical", "High", "Medium", "Low"] = "Medium"
    is_active: bool = True


class ConversationCreate(BaseModel):
    initial_message: str = Field(default="", max_length=2000)


class ChatMessageCreate(BaseModel):
    message: str = Field(min_length=1, max_length=2000)

    @field_validator("message")
    @classmethod
    def _non_empty(cls, v: str) -> str:
        v = v.strip()
        if not v:
            raise ValueError("Message cannot be empty")
        return v


class UnifiedChatbotMessageRequest(BaseModel):
    message: str | None = Field(default=None, max_length=2000)
    text: str | None = Field(default=None, max_length=2000)
    prompt: str | None = Field(default=None, max_length=2000)
    query: str | None = Field(default=None, max_length=2000)
    conversation_id: str | None = Field(default=None, max_length=64)
    session_id: str | None = Field(default=None, max_length=64)
    history: list[dict[str, Any]] | None = None
    confirm_ticket: bool = False
    confirmed: bool = False
    create_ticket: bool = False
    issue_type: str | None = Field(default=None, max_length=60)
    category: str | None = Field(default=None, max_length=80)
    subcategory: str | None = Field(default=None, max_length=80)
    subject: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    work_location: WorkLocation | None = None
    asset_code: str | None = Field(default=None, max_length=40)
    requested_asset: str | None = Field(default=None, max_length=40)
    reason: str | None = Field(default=None, max_length=1000)

    @model_validator(mode="after")
    def _normalize(self):
        raw_msg = self.message if self.message is not None else (self.text or self.prompt or self.query or "")
        self.message = raw_msg.strip()
        raw_cid = self.conversation_id if self.conversation_id is not None else (self.session_id or "")
        self.conversation_id = raw_cid.strip() or None
        self.confirm_ticket = bool(self.confirm_ticket or self.confirmed or self.create_ticket)
        if not self.confirm_ticket and not self.message:
            raise ValueError("Message cannot be empty")
        return self


class ChatCreateTicketBody(BaseModel):
    confirmed: bool = False
    issue_type: str | None = Field(default=None, max_length=60)
    category: str | None = Field(default=None, max_length=80)
    subcategory: str | None = Field(default=None, max_length=80)
    subject: str | None = Field(default=None, max_length=120)
    description: str | None = Field(default=None, max_length=2000)
    work_location: WorkLocation | None = None
    asset_code: str | None = Field(default=None, max_length=40)
    requested_asset: str | None = Field(default=None, max_length=40)
    reason: str | None = Field(default=None, max_length=1000)


class AssetCreate(BaseModel):
    asset_code: str
    serial_number: str = Field(min_length=1, max_length=60)
    asset_type: str
    brand: str = Field(min_length=1, max_length=40)
    model: str = Field(min_length=1, max_length=60)
    specifications: str = Field(default="", max_length=300)

    @field_validator("asset_code")
    @classmethod
    def _code(cls, v: str) -> str:
        v = v.strip().upper()
        if not ASSET_CODE_RE.match(v):
            raise ValueError("Asset code must be 2-40 characters: A-Z, 0-9, - _ /")
        return v

    @field_validator("serial_number", "brand", "model", "specifications")
    @classmethod
    def _strip(cls, v: str) -> str:
        return v.strip()

    @field_validator("asset_type")
    @classmethod
    def _type(cls, v: str) -> str:
        for t in ASSET_TYPES:
            if t.lower() == v.strip().lower():
                return t
        raise ValueError(f"Asset type must be one of {', '.join(ASSET_TYPES)}")

    @model_validator(mode="after")
    def _nonempty(self):
        if not self.serial_number or not self.brand or not self.model:
            raise ValueError("Serial number, brand and model are required")
        return self


class AssetPatch(BaseModel):
    serial_number: str | None = Field(default=None, min_length=1, max_length=60)
    asset_type: str | None = None
    brand: str | None = Field(default=None, min_length=1, max_length=40)
    model: str | None = Field(default=None, min_length=1, max_length=60)
    specifications: str | None = Field(default=None, max_length=300)
    status: Literal["Available", "Recovered", "Faulty", "Retired"] | None = None

    @field_validator("asset_type")
    @classmethod
    def _type(cls, v: str | None) -> str | None:
        if v is None:
            return v
        for t in ASSET_TYPES:
            if t.lower() == v.strip().lower():
                return t
        raise ValueError("Invalid asset type")


class AssetAction(BaseModel):
    employee_code: str | None = Field(default=None, max_length=64)
    remarks: str = Field(default="", max_length=300)
    condition: Literal["Recovered", "Available", "Faulty"] | None = None


class AssetBulk(BaseModel):
    assets: list[dict[str, Any]] = Field(max_length=500)


class CustomizationPayload(BaseModel):
    app_name: str = Field(min_length=1, max_length=40)
    company: str = Field(default="", max_length=60)
    tagline: str = Field(default="", max_length=180)
    accent_color: str = "#2563eb"
    accent_color_2: str = "#7c3aed"
    theme: Literal["light", "dark"] = "light"
    show_stats: bool = True
    show_chart: bool = True
    login_branding: bool = True
    logo_base64: str = ""
    login_bg_base64: str = ""
    login_bg_opacity: int = Field(default=10, ge=0, le=100)

    @field_validator("accent_color", "accent_color_2")
    @classmethod
    def _hex(cls, v: str) -> str:
        if not HEX_RE.match(v):
            raise ValueError("Colors must be hex like #2563eb")
        return v

    @field_validator("logo_base64")
    @classmethod
    def _logo(cls, v: str) -> str:
        if v and (len(v) >= 400_000 or not LOGO_RE.match(v)):
            raise ValueError("Logo must be a PNG/JPG/WEBP/GIF data URI under 300KB")
        return v
    @field_validator("login_bg_base64")
    @classmethod
    def _login_bg(cls, v: str) -> str:
        if v and (len(v) >= 500_000 or not LOGO_RE.match(v)):
            raise ValueError("Login background must be a PNG/JPG/WEBP/GIF data URI under 350KB")
        return v


# ---------------------------------------------------------------------------
# Auth routes
# ---------------------------------------------------------------------------
@app.get("/api/health")
def health() -> dict[str, Any]:
    try:
        with db() as cur:
            cur.execute("SELECT 1")
        return {"ok": True, "message": "API is ready", "assistant": AI_ASSISTANT_NAME}
    except Exception as exc:
        print(f"[health] database error: {exc}")
        raise HTTPException(503, "Database unavailable") from exc


@app.post("/api/v2/auth/verify")
def verify(payload: VerifyRequest, request: Request) -> dict[str, Any]:
    code = payload.employee_code.strip().upper()[:64]
    ip = request.client.host if request.client else "unknown"
    k_user, k_ip = f"user|{code}|{ip}", f"ip|{ip}"
    if _recent_fails(k_user) >= LOGIN_MAX_FAILS or _recent_fails(k_ip) >= IP_MAX_FAILS:
        raise HTTPException(429, "Too many failed attempts. Please wait 15 minutes and try again.")
    with db() as cur:
        cur.execute("SELECT * FROM hd_users WHERE employee_code = %s", (code,))
        row = cur.fetchone()
        if row:
            ok = verify_password(payload.password, row["password_salt"], row["password_hash"]) and row["is_active"]
        else:
            hash_password(payload.password, _DUMMY_SALT)
            ok = False
        if not ok:
            _record_fail(k_user)
            _record_fail(k_ip)
            return {"ok": False}
        _clear_fails(k_user)
        _clear_fails(k_ip)
        token = secrets.token_urlsafe(32)
        cur.execute("DELETE FROM hd_sessions WHERE expires_at < NOW()")
        cur.execute(
            "INSERT INTO hd_sessions (token_hash, employee_code, expires_at) VALUES (%s, %s, NOW() + make_interval(hours => %s))",
            (_sha(token), code, SESSION_HOURS),
        )
        _audit(cur, "login", code, "user", code)
    return {"ok": True, "token": token, "must_change": bool(row["force_change"])}


@app.get("/api/v2/auth/me")
def me(u: dict = Depends(current_user)) -> dict[str, Any]:
    user = {k: v for k, v in u.items() if not k.startswith("_")}
    with db() as cur:
        cur.execute("SELECT avatar_base64 FROM hd_users WHERE employee_code = %s", (u["employee_code"],))
        r = cur.fetchone()
    user["avatar_base64"] = (r or {}).get("avatar_base64") or ""
    return {"user": user, "permissions": sorted(u["_perms"]), "scope": u["_scope"]}


@app.post("/api/v2/auth/logout")
def logout(authorization: str | None = Header(default=None)) -> dict[str, Any]:
    if authorization and authorization.startswith("Bearer "):
        with db() as cur:
            cur.execute("DELETE FROM hd_sessions WHERE token_hash = %s", (_sha(authorization[7:].strip()),))
    return {"ok": True}


@app.post("/api/v2/auth/forgot-password")
def forgot_password(payload: ForgotRequest, bg: BackgroundTasks) -> dict[str, Any]:
    email = payload.email.strip().lower()
    with db() as cur:
        cur.execute("SELECT employee_code, full_name, email FROM hd_users WHERE LOWER(email) = %s AND is_active", (email,))
        row = cur.fetchone()
        if row:
            token = secrets.token_urlsafe(32)
            cur.execute(
                "INSERT INTO hd_password_resets (token_hash, employee_code, expires_at) "
                "VALUES (%s, %s, NOW() + make_interval(mins => %s))",
                (_sha(token), row["employee_code"], RESET_TOKEN_MINUTES),
            )
            link = f"{RESET_URL_BASE}?reset_token={token}" if RESET_URL_BASE else f"Reset token: {token}"
            # Bucket idempotency by (employee, 5-minute window) so rapid retries collapse into one email
            bucket = int(time.time() // 300)
            _notify(
                bg,
                row["email"],
                "Reset your Innovatiview Helpdesk password",
                f"Hello {row['full_name']},\n\nUse the link below to reset your password. "
                f"It expires in {RESET_TOKEN_MINUTES} minutes.\n\n{link}\n\n"
                "If you did not request this, ignore this email.\n\nIT Support Team",
                "password_reset",
                idempotency_key=f"password_reset:{row['employee_code']}:{bucket}",
            )
    return {"ok": True}


@app.post("/api/v2/auth/reset-password")
def reset_password(payload: ResetRequest) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "SELECT employee_code FROM hd_password_resets WHERE token_hash = %s AND NOT used AND expires_at > NOW() FOR UPDATE",
            (_sha(payload.token),),
        )
        row = cur.fetchone()
        if not row:
            raise HTTPException(400, "This reset link is invalid or has expired.")
        salt, digest = hash_password(payload.new_password)
        cur.execute(
            "UPDATE hd_users SET password_salt=%s, password_hash=%s, force_change=FALSE, updated_at=NOW() WHERE employee_code=%s",
            (salt, digest, row["employee_code"]),
        )
        cur.execute("UPDATE hd_password_resets SET used = TRUE WHERE token_hash = %s", (_sha(payload.token),))
        cur.execute("DELETE FROM hd_sessions WHERE employee_code = %s", (row["employee_code"],))
        _audit(cur, "password_reset", row["employee_code"], "user", row["employee_code"])
    return {"ok": True}


@app.post("/api/v2/auth/change-password")
def change_password(
    payload: ChangePasswordRequest,
    authorization: str | None = Header(default=None),
    u: dict = Depends(current_user),
) -> dict[str, Any]:
    fail_key = f"pw|{u['employee_code']}"
    if _recent_fails(fail_key) >= LOGIN_MAX_FAILS:
        raise HTTPException(429, "Too many failed attempts. Please wait 15 minutes and try again.")
    if payload.new_password == payload.current_password:
        raise HTTPException(400, "New password must be different from the current password.")
    with db() as cur:
        cur.execute("SELECT password_salt, password_hash FROM hd_users WHERE employee_code = %s", (u["employee_code"],))
        row = cur.fetchone()
        if not row or not verify_password(payload.current_password, row["password_salt"], row["password_hash"]):
            _record_fail(fail_key)
            raise HTTPException(400, "Current password is incorrect.")
        _clear_fails(fail_key)
        salt, digest = hash_password(payload.new_password)
        cur.execute(
            "UPDATE hd_users SET password_salt=%s, password_hash=%s, force_change=FALSE, updated_at=NOW() WHERE employee_code=%s",
            (salt, digest, u["employee_code"]),
        )
        keep = _sha((authorization or "")[7:].strip())
        cur.execute("DELETE FROM hd_sessions WHERE employee_code = %s AND token_hash <> %s", (u["employee_code"], keep))
        _audit(cur, "password_changed", u["employee_code"], "user", u["employee_code"])
    return {"ok": True}


_PROFILE_COLS = (
    "employee_code, full_name, email, phone, role, team, admin_type, designation, "
    "department, reporting_manager, office_location, is_active, created_at, updated_at"
)


@app.patch("/api/v2/auth/profile")
def update_profile(body: ProfilePatch, u: dict = Depends(current_user)) -> dict[str, Any]:
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(400, "Nothing to update.")
    code = u["employee_code"]
    with db() as cur:
        cur.execute("SELECT full_name, phone, designation, department, office_location FROM hd_users WHERE employee_code = %s FOR UPDATE", (code,))
        before = cur.fetchone() or {}
        set_sql = ", ".join(f"{k} = %s" for k in updates)  # keys come from ProfilePatch, never from the client
        cur.execute(f"UPDATE hd_users SET {set_sql}, updated_at = NOW() WHERE employee_code = %s", (*updates.values(), code))
        _audit(cur, "profile_updated", code, "user", code, dict(before), updates)
        cur.execute(f"SELECT {_PROFILE_COLS} FROM hd_users WHERE employee_code = %s", (code,))
        row = clean(cur.fetchone())
    return {"user": row}


@app.put("/api/v2/auth/avatar")
def set_avatar(body: AvatarBody, u: dict = Depends(current_user)) -> dict[str, Any]:
    with db() as cur:
        cur.execute("UPDATE hd_users SET avatar_base64 = %s, updated_at = NOW() WHERE employee_code = %s", (body.avatar_base64, u["employee_code"]))
        _audit(cur, "avatar_updated", u["employee_code"], "user", u["employee_code"])
    return {"ok": True}


@app.delete("/api/v2/auth/avatar")
def delete_avatar(u: dict = Depends(current_user)) -> dict[str, Any]:
    with db() as cur:
        cur.execute("UPDATE hd_users SET avatar_base64 = '', updated_at = NOW() WHERE employee_code = %s", (u["employee_code"],))
        _audit(cur, "avatar_removed", u["employee_code"], "user", u["employee_code"])
    return {"ok": True}


# ---------------------------------------------------------------------------
# Customization (public GET returns only branding fields)
# ---------------------------------------------------------------------------
_BRANDING_KEYS = {
    "app_name", "company", "tagline", "accent_color", "accent_color_2", "theme",
    "show_stats", "show_chart", "login_branding", "logo_base64",
    "login_bg_base64", "login_bg_opacity",
}


@app.get("/api/v2/customization")
def get_customization() -> dict[str, Any]:
    with db() as cur:
        cur.execute("SELECT data FROM hd_settings WHERE id = 1")
        row = cur.fetchone()
    raw = row["data"] if row and isinstance(row["data"], dict) else {}
    public = {k: v for k, v in raw.items() if k in _BRANDING_KEYS}
    return {"ok": True, "data": public}


@app.post("/api/v2/customization")
def save_customization(payload: CustomizationPayload, u: dict = Depends(require_perm("settings.manage"))) -> dict[str, Any]:
    data = payload.model_dump()
    with db() as cur:
        cur.execute("SELECT data FROM hd_settings WHERE id = 1")
        old = cur.fetchone()
        old_data = old["data"] if old and isinstance(old["data"], dict) else {}
        # Preserve non-branding keys (e.g. smtp_*) that may have been set out-of-band
        merged = {**old_data, **data}
        cur.execute(
            "INSERT INTO hd_settings (id, data, updated_at) VALUES (1, %s, NOW()) "
            "ON CONFLICT (id) DO UPDATE SET data = EXCLUDED.data, updated_at = NOW()",
            (Json(merged),),
        )
        prev = {k: v for k, v in old_data.items() if k != "logo_base64"}
        _audit(
            cur,
            "customization_saved",
            u["employee_code"],
            "settings",
            "branding",
            prev,
            {k: v for k, v in data.items() if k != "logo_base64"},
        )
    return {"ok": True, "message": "Settings saved successfully"}

@app.get("/api/v2/ticket-categories")
def ticket_categories(_: dict = Depends(current_user)) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            """
            SELECT id, issue_type, category, subcategory,
                   assigned_team, default_priority
            FROM hd_category_configs
            WHERE is_active = TRUE
            ORDER BY id ASC
            """
        )
        rows = cur.fetchall()

    grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
    configured_list: list[dict[str, Any]] = []

    for r in rows:
        raw_issue_type = str(r["issue_type"] or r["category"] or "Other")
        frontend_issue_type = raw_issue_type.split("/", 1)[0].strip()
        item = {
            "id": r["id"],
            "issue_type": frontend_issue_type,
            "category": r["category"],
            "name": r["subcategory"],
            "subcategory": r["subcategory"],
            "team": r["assigned_team"],
            "priority": r["default_priority"],
        }
        configured_list.append(item)
        grouped[r["category"]].append({
            "id": r["id"],
            "subcategory": r["subcategory"],
            "team": r["assigned_team"],
            "priority": r["default_priority"],
        })

    return {
        "categories": configured_list,
        "configured_categories": configured_list,
        "hierarchy": dict(grouped),
        "new_asset_request_types": NEW_ASSET_REQUEST_TYPES,
    }

# ---------------------------------------------------------------------------
# Tickets
# ---------------------------------------------------------------------------
TICKET_SQL = """
SELECT t.*,
  ru.full_name AS raised_by_name, ru.email AS raised_by_email,
  ru.department AS department, ru.office_location AS office_location,
  eu.full_name AS assigned_to_name, rs.full_name AS resolved_by_name,
  es.full_name AS escalated_by_name, cl.full_name AS closed_by_name,
  ra.full_name AS replacement_approved_by_name, ro.full_name AS reopened_by_name,
  COALESCE(NULLIF(TRIM(COALESCE(a.brand,'') || ' ' || COALESCE(a.model,'')), ''), a.asset_type, '') AS asset_name
FROM hd_tickets t
JOIN hd_users ru ON ru.employee_code = t.raised_by
LEFT JOIN hd_users eu ON eu.employee_code = t.assigned_to
LEFT JOIN hd_users rs ON rs.employee_code = t.resolved_by
LEFT JOIN hd_users es ON es.employee_code = t.escalated_by
LEFT JOIN hd_users cl ON cl.employee_code = t.closed_by
LEFT JOIN hd_users ra ON ra.employee_code = t.replacement_approved_by
LEFT JOIN hd_users ro ON ro.employee_code = t.reopened_by
LEFT JOIN hd_assets a ON a.asset_code = t.asset_code
"""

_USER_HIDDEN = (
    "escalation_status", "escalation_type", "escalation_reason",
    "escalated_by", "escalated_by_name", "escalated_at", "assignment_type",
)


def ticket_out(row: dict, viewer: dict, policy: dict[str, Any] | None = None) -> dict[str, Any]:
    d = clean(row) or {}
    d["ticket_id"] = d["id"]
    pol = policy or {
        "pending_threshold_hours": DEFAULT_PENDING_THRESHOLD_HOURS,
        "pending_statuses": DEFAULT_PENDING_STATUSES,
    }
    is_overdue, hours_overdue, age_hours = compute_overdue_metrics(
        row.get("created_at"), row.get("status", "Open"), pol
    )
    d["is_overdue"] = is_overdue
    d["hours_overdue"] = hours_overdue
    d["age_hours"] = age_hours
    if viewer["role"] == "user":
        for k in _USER_HIDDEN:
            d[k] = None
    return d


def _get_ticket(cur: Any, ticket_id: str, lock: bool = False) -> dict:
    tid = (ticket_id or "").strip()[:40]
    cur.execute(TICKET_SQL + " WHERE t.id = %s" + (" FOR UPDATE OF t" if lock else ""), (tid,))
    row = cur.fetchone()
    if not row:
        raise HTTPException(404, "Ticket not found")
    return row


def _check_visible(u: dict, t: dict) -> None:
    """Engineers see tickets on their own team (plus Inventory-claimed own). Users see their own."""
    if u["role"] == "user":
        ok = t["raised_by"] == u["employee_code"]
    elif u["role"] == "engineer":
        team = u.get("team")
        if t["assigned_team"] == "Inventory":
            ok = team == "Inventory" or t["assigned_to"] == u["employee_code"]
        else:
            ok = t["assigned_to"] == u["employee_code"] or (
                team is not None and t["assigned_team"] == team
            )
    else:
        ok = t["assigned_team"] is None or t["assigned_team"] in u["_scope"]["assign_teams"]
    if not ok:
        raise HTTPException(404, "Ticket not found")


def _is_active(t: dict, policy: dict[str, Any] | None = None) -> bool:
    if t["status"] in ("Resolved", "Closed"):
        return False
    pending = set((policy or {}).get("pending_statuses") or ACTIVE_STATUSES)
    return t["status"] in pending or t["status"] in ACTIVE_STATUSES


def _mine(u: dict, t: dict) -> bool:
    return t["assigned_to"] == u["employee_code"]


def _my_queue(u: dict, t: dict) -> bool:
    return t["assigned_to"] is None and bool(u.get("team")) and t["assigned_team"] == u["team"]


def _admin_scope(u: dict, t: dict) -> bool:
    return u["role"] == "admin" and (t["assigned_team"] is None or t["assigned_team"] in u["_scope"]["assign_teams"])


def _activity(cur: Any, tid: str, action: str, title: str, message: str, actor: str, internal: bool = False) -> None:
    cur.execute(
        "INSERT INTO hd_ticket_activity (ticket_id, action, title, message, actor, internal) VALUES (%s,%s,%s,%s,%s,%s)",
        (tid, action, title, message, actor, internal),
    )


def _log_assignment(
    cur: Any, tid: str, atype: str, pt: str | None, nt: str | None,
    pe: str | None, ne: str | None, by: str, reason: str,
) -> None:
    cur.execute(
        "INSERT INTO hd_ticket_assignments (ticket_id, assignment_type, previous_team, new_team, previous_engineer, "
        "new_engineer, assigned_by, reason) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
        (tid, atype, pt, nt, pe, ne, by, reason),
    )


def _default_work_location(u: dict, provided: WorkLocation | None) -> dict[str, str]:
    if provided is not None:
        return provided.model_dump()
    loc = (u.get("office_location") or "").strip()
    if loc == "Noida Head Office":
        return WorkLocation(location="Noida Head Office", floor="2nd Floor").model_dump()
    if loc in ("Mundka", "Naraina"):
        return WorkLocation(location=loc).model_dump()
    return WorkLocation(location="Work From Home").model_dump()


def _create_ticket_internal(cur: Any, body: TicketCreate, u: dict, policy: dict[str, Any]) -> tuple[dict, str]:
    if (
        body.issue_type.lower() == "other"
        or body.category.lower() == "other"
        or body.subcategory.lower() == "other"
        or (body.ticket_type == "NEW_ASSET_REQUEST" and (body.requested_asset or "").lower() == "other")
    ):
        _validate_meaningful_description(body.description or body.reason, "Reason/Description")

    if body.ticket_type == "NEW_ASSET_REQUEST":
        issue_type = "INVENTORY"
        category = "INVENTORY"
        subcategory = body.requested_asset or "Other"
        team = "Inventory"
        cur.execute(
            "SELECT default_priority FROM hd_category_configs WHERE category = 'INVENTORY' AND LOWER(subcategory) = LOWER(%s) LIMIT 1",
            (subcategory,),
        )
        r_prio = cur.fetchone()
        priority = r_prio["default_priority"] if r_prio else "Medium"
    else:
        issue_type, category, subcategory, team, priority = _resolve_category_routing(
            cur, body.issue_type, body.category, body.subcategory
        )

    if body.asset_code:
        cur.execute(
            "SELECT asset_code FROM hd_assets WHERE UPPER(asset_code) = UPPER(%s) AND assigned_to = %s AND status = 'Assigned'",
            (body.asset_code, u["employee_code"]),
        )
        if not cur.fetchone():
            raise HTTPException(400, "That asset is not assigned to you.")

    sla = _resolve_sla(cur, issue_type, subcategory)
    if sla:
        sla_hours, sla_name, sla_warn = int(sla["resolution_hours"]), sla["name"], int(sla["warn_hours"])
    else:
        # no admin policy saved yet -> old priority based rule
        res_days_map = policy.get("resolution_sla_days") or {}
        sla_hours, sla_name, sla_warn = int(res_days_map.get(priority, SLA_DAYS)) * 24, "", None

    work_loc = _default_work_location(u, body.work_location)
    inv_status = "Pending Check" if body.ticket_type == "NEW_ASSET_REQUEST" else ""

    cur.execute("SELECT nextval('hd_ticket_seq') AS n")
    tid = f"INN-{cur.fetchone()['n']:06d}"

    cur.execute(
        """
        INSERT INTO hd_tickets (
            id, issue_type, category, subcategory, ticket_type, subject, description,
            priority, status, assigned_team, raised_by, asset_code, work_location,
            requested_asset_type, request_reason, inventory_status,
            sla_category, sla_resolution_hours, sla_warn_hours, sla_due_at
        )
        VALUES (%s,%s,%s,%s,%s,%s,%s,%s,'Open',%s,%s,%s,%s,%s,%s,%s,%s,%s,%s, NOW() + make_interval(hours => %s))
        """,
        (
            tid, issue_type, category, subcategory, body.ticket_type, body.subject, body.description,
            priority, team, u["employee_code"], body.asset_code, Json(work_loc),
            body.requested_asset or "", body.reason or "", inv_status,
            sla_name, sla_hours, sla_warn, sla_hours,
        ),
    )

    act_msg = (
        f"New Asset Request ({subcategory}) routed to the {team} team."
        if body.ticket_type == "NEW_ASSET_REQUEST"
        else f"Routed to the {team} team."
    )
    _activity(cur, tid, "created", "Ticket created", act_msg, u["employee_code"])
    _audit(
        cur, "ticket_created", u["employee_code"], "ticket", tid, {},
        {"ticket_type": body.ticket_type, "team": team, "category": category,
         "subcategory": subcategory, "requested_asset": body.requested_asset or ""},
    )
    row = _get_ticket(cur, tid)
    return row, team


def _queue_ticket_creation_emails(bg: BackgroundTasks, row: dict, u: dict, inv_emails: list[str]) -> None:
    tid = row["id"]
    cat_label = f"{row['category']}" + (f" / {row['subcategory']}" if row.get("subcategory") else "")
    assigned_eng = row.get("assigned_to_name") or "Unassigned (Queued)"
    created_str = jv(row.get("created_at"))

    _notify(
        bg, u["email"], f"Ticket Created Successfully - {tid}",
        f"Hello {u['full_name']},\n\nYour IT support ticket has been created.\n\n"
        f"Ticket ID: {tid}\nSubject: {row['subject']}\nCategory: {cat_label}\n"
        f"Description: {row['description']}\nPriority: {row['priority']}\n"
        f"Creation Time: {created_str}\nCurrent Status: {row['status']}\n"
        f"Assigned Engineer: {assigned_eng}\nAssigned Team: {row['assigned_team']}\n\n"
        "You can track its progress in the Innovatiview Helpdesk portal.\n\nRegards,\nIT Support Team",
        "ticket_confirmation", tid,
        idempotency_key=f"ticket_confirmation:{tid}:{u['email'].lower()}",
    )

    if row.get("assigned_team") == "Inventory" or row.get("ticket_type") == "NEW_ASSET_REQUEST":
        for inv_email in inv_emails:
            _notify(
                bg, inv_email,
                f"New Inventory Ticket - {tid} ({row.get('requested_asset_type') or row['subcategory'] or row['subject']})",
                f"Hello Inventory Team,\n\nA new inventory/asset ticket has been submitted.\n\n"
                f"Ticket ID: {tid}\nType: {row['ticket_type']}\n"
                f"Requested Asset / Item: {row.get('requested_asset_type') or row['subcategory'] or row['subject']}\n"
                f"Requested By: {u['full_name']} ({u['employee_code']})\nPriority: {row['priority']}\n"
                f"Reason / Details: {row['description']}\n\n"
                "Please review and claim from the Inventory Queue.\n\nIT Support System",
                "inventory_ticket_created", tid,
                idempotency_key=f"inventory_ticket_created:{tid}:{inv_email.lower()}",
            )


# ----- LIST / CREATE / STATIC ROUTES (before {ticket_id}) -------------------
@app.get("/api/v2/tickets")
def list_tickets(limit: int = Query(default=2000, ge=1, le=5000), u: dict = Depends(current_user)) -> dict[str, Any]:
    where, params = "", []
    if u["role"] == "user":
        where, params = " WHERE t.raised_by = %s", [u["employee_code"]]
    elif u["role"] == "engineer":
        if u.get("team") == "Inventory":
            where, params = " WHERE (t.assigned_team = 'Inventory' OR t.assigned_to = %s)", [u["employee_code"]]
        else:
            where, params = (
                " WHERE ((t.assigned_team = %s) OR t.assigned_to = %s)",
                [u.get("team"), u["employee_code"]],
            )
    elif u["role"] == "admin":
        where, params = " WHERE (t.assigned_team IS NULL OR t.assigned_team = ANY(%s))", [u["_scope"]["assign_teams"]]

    with db() as cur:
        policy = _get_sla_policy(cur)
        cur.execute(TICKET_SQL + where + " ORDER BY t.created_at DESC, t.id DESC LIMIT %s", tuple(params + [limit]))
        rows = cur.fetchall()
    return {"tickets": [ticket_out(r, u, policy) for r in rows]}


@app.post("/api/v2/tickets", status_code=201)
def create_ticket(
    body: TicketCreate, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.create"))
) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        row, team = _create_ticket_internal(cur, body, u, policy)
        inv_emails = _inventory_team_emails(cur) if (team == "Inventory" or body.ticket_type == "NEW_ASSET_REQUEST") else []
    _queue_ticket_creation_emails(bg, row, u, inv_emails)
    return {"ticket": ticket_out(row, u, policy)}


@app.post("/api/v2/tickets/asset-request", status_code=201)
def create_new_asset_request(
    body: NewAssetRequestCreate, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.create"))
) -> dict[str, Any]:
    payload = TicketCreate(
        ticket_type="NEW_ASSET_REQUEST", issue_type="INVENTORY", category="INVENTORY",
        subcategory=body.requested_asset, subject=f"New Asset Request: {body.requested_asset}",
        description=body.description or body.reason, requested_asset=body.requested_asset,
        reason=body.reason, work_location=body.work_location,
    )
    with db() as cur:
        policy = _get_sla_policy(cur)
        row, _ = _create_ticket_internal(cur, payload, u, policy)
        inv_emails = _inventory_team_emails(cur)
    _queue_ticket_creation_emails(bg, row, u, inv_emails)
    return {"ticket": ticket_out(row, u, policy)}


@app.get("/api/v2/tickets/unassigned")
def list_unassigned_tickets(
    limit: int = Query(default=500, ge=1, le=2000), u: dict = Depends(current_user)
) -> dict[str, Any]:
    if u["role"] == "user":
        raise HTTPException(403, "You do not have permission to view the unassigned queue.")

    with db() as cur:
        policy = _get_sla_policy(cur)
        pending = list(policy.get("pending_statuses") or ACTIVE_STATUSES)
        if u["role"] == "engineer":
            team = u.get("team")
            if not team:
                return {"tickets": []}
            cur.execute(
                TICKET_SQL
                + " WHERE t.assigned_to IS NULL AND t.assigned_team = %s AND t.status = ANY(%s) "
                "ORDER BY t.created_at ASC, t.id ASC LIMIT %s",
                (team, pending, limit),
            )
        else:
            cur.execute(
                TICKET_SQL
                + " WHERE t.assigned_to IS NULL AND (t.assigned_team IS NULL OR t.assigned_team = ANY(%s)) "
                "AND t.status = ANY(%s) ORDER BY t.created_at ASC, t.id ASC LIMIT %s",
                (u["_scope"]["assign_teams"], pending, limit),
            )
        rows = cur.fetchall()
    return {"tickets": [ticket_out(r, u, policy) for r in rows]}


@app.get("/api/v2/tickets/overdue")
def list_overdue_tickets(
    limit: int = Query(default=500, ge=1, le=2000), u: dict = Depends(current_user)
) -> dict[str, Any]:
    if u["role"] == "user":
        raise HTTPException(403, "You do not have permission to view the overdue dashboard.")

    with db() as cur:
        policy = _get_sla_policy(cur)
        threshold_hours = int(policy.get("pending_threshold_hours", DEFAULT_PENDING_THRESHOLD_HOURS))
        pending = list(policy.get("pending_statuses") or ACTIVE_STATUSES)

        if u["role"] == "engineer":
            if u.get("team") == "Inventory":
                scope_sql = " AND (t.assigned_team = 'Inventory' OR t.assigned_to = %s)"
                params: list[Any] = [pending, threshold_hours, u["employee_code"], limit]
            else:
                scope_sql = " AND ((t.assigned_team = %s) OR t.assigned_to = %s)"
                params = [pending, threshold_hours, u.get("team"), u["employee_code"], limit]
        else:
            scope_sql = " AND (t.assigned_team IS NULL OR t.assigned_team = ANY(%s))"
            params = [pending, threshold_hours, u["_scope"]["assign_teams"], limit]

        cur.execute(
            TICKET_SQL
            + " WHERE t.status = ANY(%s) AND t.created_at < NOW() - make_interval(hours => %s)"
            + scope_sql
            + " ORDER BY t.created_at ASC, t.id ASC LIMIT %s",
            tuple(params),
        )
        rows = cur.fetchall()

    return {
        "pending_threshold_hours": threshold_hours,
        "count": len(rows),
        "tickets": [ticket_out(r, u, policy) for r in rows],
    }


@app.get("/api/v2/tickets/inventory")
def list_inventory_tickets(
    limit: int = Query(default=1000, ge=1, le=5000), u: dict = Depends(require_perm("tickets.inventory_process"))
) -> dict[str, Any]:
    if u["role"] == "admin" and "Inventory" not in u["_scope"]["assign_teams"]:
        raise HTTPException(403, "Inventory tickets are outside your administrative scope.")
    with db() as cur:
        policy = _get_sla_policy(cur)
        cur.execute(
            TICKET_SQL
            + " WHERE (t.assigned_team = 'Inventory' OR t.ticket_type = 'NEW_ASSET_REQUEST') "
            "ORDER BY t.created_at DESC, t.id DESC LIMIT %s",
            (limit,),
        )
        rows = cur.fetchall()
    return {"tickets": [ticket_out(r, u, policy) for r in rows]}


@app.get("/api/v2/tickets/inventory/unassigned")
def list_unassigned_inventory_tickets(
    limit: int = Query(default=500, ge=1, le=2000), u: dict = Depends(require_perm("tickets.inventory_process"))
) -> dict[str, Any]:
    if u["role"] == "admin" and "Inventory" not in u["_scope"]["assign_teams"]:
        raise HTTPException(403, "Inventory tickets are outside your administrative scope.")
    with db() as cur:
        policy = _get_sla_policy(cur)
        pending = list(policy.get("pending_statuses") or ACTIVE_STATUSES)
        cur.execute(
            TICKET_SQL
            + " WHERE (t.assigned_team = 'Inventory' OR t.ticket_type = 'NEW_ASSET_REQUEST') "
            "AND t.assigned_to IS NULL AND t.status = ANY(%s) ORDER BY t.created_at ASC, t.id ASC LIMIT %s",
            (pending, limit),
        )
        rows = cur.fetchall()
    return {"tickets": [ticket_out(r, u, policy) for r in rows]}

# ----- TICKET EXPORT (CSV generated on the server) --------------------------
_EXPORT_MAX_ROWS = 10000
_EXPORT_ID_RE = re.compile(r"^[A-Za-z0-9_\-]{1,40}$")
_EXPORT_KEYS = {"date_from", "date_to", "main_category", "subcategory", "specific_issue",
                "status", "priority", "team", "engineer", "search", "view"}


class TicketExportBody(BaseModel):
    scope: Literal["filtered", "all", "category", "subcategory", "selected"]
    filters: dict[str, str] = Field(default_factory=dict)
    ticket_ids: list[str] = Field(default_factory=list, max_length=500)


def _csv_safe(v: Any) -> str:
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@", "\t", "\r") else s


@app.post("/api/v2/tickets/export")
def export_tickets(body: TicketExportBody, u: dict = Depends(require_perm("analytics.view"))) -> Response:
    f = {k: str(v).strip() for k, v in body.filters.items() if k in _EXPORT_KEYS and str(v).strip()}
    if body.scope in ("all", "selected"):
        f = {}
    elif body.scope == "category":
        f = {k: v for k, v in f.items() if k == "main_category"}
    elif body.scope == "subcategory":
        f = {k: v for k, v in f.items() if k in ("main_category", "subcategory", "specific_issue")}

    def _d(v: str | None, label: str):
        if not v:
            return None
        try:
            return datetime.strptime(v, "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(400, f"{label} must be YYYY-MM-DD")

    d_from, d_to = _d(f.get("date_from"), "date_from"), _d(f.get("date_to"), "date_to")
    if d_from and d_to and d_from > d_to:
        raise HTTPException(400, "date_from must be before date_to")
    if f.get("status") and f["status"] not in ALL_TICKET_STATUSES:
        raise HTTPException(400, "Invalid status")
    if f.get("priority") and f["priority"] not in PRIORITIES:
        raise HTTPException(400, "Invalid priority")
    scope_teams = u["_scope"]["assign_teams"]
    if f.get("team") and (f["team"] not in TEAMS or f["team"] not in scope_teams):
        raise HTTPException(403, "That team is outside your administrative scope.")

    MAIN = "COALESCE(NULLIF(t.closure_main_category,''), NULLIF(split_part(t.issue_type,'/',1),''), 'Unspecified')"
    SUB = "COALESCE(NULLIF(t.closure_subcategory,''), NULLIF(t.subcategory,''), NULLIF(t.category,''), 'Unspecified')"
    ISSUE = "COALESCE(NULLIF(t.closure_issue_type,''), NULLIF(t.subcategory,''), NULLIF(t.category,''), 'Unspecified')"

    where = ["(t.assigned_team IS NULL OR t.assigned_team = ANY(%s))"]
    params: list[Any] = [scope_teams]

    if body.scope == "selected":
        ids = [i.strip() for i in body.ticket_ids if _EXPORT_ID_RE.match(i.strip())]
        if not ids:
            raise HTTPException(400, "Select at least one valid ticket.")
        where.append("t.id = ANY(%s)"); params.append(ids)
    if d_from:
        where.append("t.created_at >= %s::date"); params.append(d_from)
    if d_to:
        where.append("t.created_at < (%s::date + 1)"); params.append(d_to)
    if f.get("main_category"):
        where.append(f"LOWER({MAIN}) = LOWER(%s)"); params.append(f["main_category"])
    if f.get("subcategory"):
        where.append(f"LOWER({SUB}) = LOWER(%s)"); params.append(f["subcategory"])
    if f.get("specific_issue"):
        where.append(f"LOWER({ISSUE}) = LOWER(%s)"); params.append(f["specific_issue"])
    if f.get("status"):
        where.append("t.status = %s"); params.append(f["status"])
    if f.get("priority"):
        where.append("t.priority = %s"); params.append(f["priority"])
    if f.get("team"):
        where.append("t.assigned_team = %s"); params.append(f["team"])
    if f.get("engineer"):
        where.append("UPPER(t.assigned_to) = UPPER(%s)"); params.append(f["engineer"])
    if f.get("search"):
        q = f["search"][:80].replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
        where.append("(t.id ILIKE %s OR t.subject ILIKE %s OR t.category ILIKE %s OR t.raised_by ILIKE %s "
                     "OR ru.full_name ILIKE %s OR eu.full_name ILIKE %s)")
        params += [f"%{q}%"] * 6

    with db() as cur:
        policy = _get_sla_policy(cur)
        pending = list(policy.get("pending_statuses") or ACTIVE_STATUSES)
        threshold = int(policy.get("pending_threshold_hours", DEFAULT_PENDING_THRESHOLD_HOURS))
        view = f.get("view")
        if view == "unassigned":
            where.append("t.assigned_to IS NULL AND t.status NOT IN ('Resolved','Closed')")
        elif view == "open":
            where.append("t.status IN ('Open','Assigned')")
        elif view == "progress":
            where.append("t.status = 'In Progress'")
        elif view == "escalated":
            where.append("LOWER(COALESCE(t.escalation_status,'')) = 'pending'")
        elif view == "resolved":
            where.append("t.status = 'Resolved'")
        elif view == "closed":
            where.append("t.status = 'Closed'")
        elif view == "overdue":
            where.append("t.status = ANY(%s) AND t.created_at < NOW() - make_interval(hours => %s)")
            params += [pending, threshold]

        cur.execute(
            TICKET_SQL + " WHERE " + " AND ".join(where) + " ORDER BY t.created_at DESC, t.id DESC LIMIT %s",
            tuple(params + [_EXPORT_MAX_ROWS + 1]),
        )
        rows = cur.fetchall()
        if len(rows) > _EXPORT_MAX_ROWS:
            raise HTTPException(400, f"Too many tickets (max {_EXPORT_MAX_ROWS}). Narrow the filters and try again.")
        _audit(cur, "tickets_exported", u["employee_code"], "ticket", "export", {},
               {"scope": body.scope, "filters": f, "rows": len(rows)})

    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(["Ticket ID", "Subject", "Category", "Subcategory", "Assigned Team", "Engineer Code", "Engineer",
                "Requester Code", "Requester", "Department", "Priority", "Status", "Created", "Resolved", "Closed",
                "Closure Main Category", "Closure Subcategory", "Closure Issue", "Resolution Remarks"])
    for r in rows:
        w.writerow([_csv_safe(x) for x in (
            r.get("id"), r.get("subject"), r.get("category"), r.get("subcategory"), r.get("assigned_team"),
            r.get("assigned_to"), r.get("assigned_to_name"), r.get("raised_by"), r.get("raised_by_name"),
            r.get("department"), r.get("priority"), r.get("status"), jv(r.get("created_at")),
            jv(r.get("resolved_at")), jv(r.get("closed_at")), r.get("closure_main_category"),
            r.get("closure_subcategory"), r.get("closure_issue_type"), r.get("resolution_remarks"),
        )])
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M")
    return Response(
        content=("\ufeff" + buf.getvalue()).encode("utf-8"),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="tickets_export_{stamp}.csv"'},
    )


@app.get("/api/v2/tickets/{ticket_id}")
def get_ticket(ticket_id: str, u: dict = Depends(current_user)) -> dict[str, Any]:
    staff = u["role"] in ("engineer", "admin")
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id)
        _check_visible(u, t)
        cur.execute(
            "SELECT a.action, a.title, a.message, a.actor, a.created_at, p.full_name AS actor_name "
            "FROM hd_ticket_activity a LEFT JOIN hd_users p ON p.employee_code = a.actor "
            "WHERE a.ticket_id = %s" + ("" if staff else " AND NOT a.internal") + " ORDER BY a.id DESC",
            (t["id"],),
        )
        activity = [clean(r) for r in cur.fetchall()]
        assignments, escalations = [], []
        if staff:
            cur.execute(
                "SELECT h.*, pe.full_name AS previous_engineer_name, ne.full_name AS new_engineer_name, "
                "ab.full_name AS assigned_by_name FROM hd_ticket_assignments h "
                "LEFT JOIN hd_users pe ON pe.employee_code = h.previous_engineer "
                "LEFT JOIN hd_users ne ON ne.employee_code = h.new_engineer "
                "LEFT JOIN hd_users ab ON ab.employee_code = h.assigned_by "
                "WHERE h.ticket_id = %s ORDER BY h.id DESC",
                (t["id"],),
            )
            assignments = [clean(r) for r in cur.fetchall()]
            cur.execute(
                "SELECT e.*, p.full_name AS escalated_by_name FROM hd_ticket_escalations e "
                "LEFT JOIN hd_users p ON p.employee_code = e.escalated_by WHERE e.ticket_id = %s ORDER BY e.id DESC",
                (t["id"],),
            )
            escalations = [clean(r) for r in cur.fetchall()]
    return {
        "ticket": ticket_out(t, u, policy),
        "assignment_history": assignments,
        "escalation_history": escalations,
        "activity": activity,
    }


@app.get("/api/v2/tickets/{ticket_id}/assignment-history")
def get_ticket_assignment_history(ticket_id: str, u: dict = Depends(current_user)) -> dict[str, Any]:
    if u["role"] == "user":
        raise HTTPException(403, "You do not have permission to view assignment history.")
    with db() as cur:
        t = _get_ticket(cur, ticket_id)
        _check_visible(u, t)
        cur.execute(
            "SELECT h.*, pe.full_name AS previous_engineer_name, ne.full_name AS new_engineer_name, "
            "ab.full_name AS assigned_by_name FROM hd_ticket_assignments h "
            "LEFT JOIN hd_users pe ON pe.employee_code = h.previous_engineer "
            "LEFT JOIN hd_users ne ON ne.employee_code = h.new_engineer "
            "LEFT JOIN hd_users ab ON ab.employee_code = h.assigned_by "
            "WHERE h.ticket_id = %s ORDER BY h.id DESC",
            (t["id"],),
        )
        assignments = [clean(r) for r in cur.fetchall()]
    return {"ticket_id": t["id"], "assignment_history": assignments}


# ----- ACTIONS --------------------------------------------------------------
def _claim_ticket_impl(ticket_id: str, bg: BackgroundTasks, u: dict) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if u["role"] != "engineer" or not u.get("team") or t["assigned_team"] != u["team"]:
            raise HTTPException(403, f"Only {t['assigned_team'] or 'the owning team'} engineers can claim this ticket.")
        if not _is_active(t, policy):
            raise HTTPException(409, "This ticket is no longer active.")
        if t["assigned_to"]:
            raise HTTPException(409, "This ticket was already claimed or assigned to someone else.")

        cur.execute(
            """
            UPDATE hd_tickets
            SET assigned_to = %s,
                assignment_type = 'self_assign',
                status = CASE WHEN status = 'Open' THEN 'Assigned' ELSE status END,
                updated_at = NOW()
            WHERE id = %s AND assigned_to IS NULL
            RETURNING id
            """,
            (u["employee_code"], t["id"]),
        )
        if not cur.fetchone():
            raise HTTPException(409, "This ticket was already claimed by another engineer.")

        _log_assignment(
            cur, t["id"], "self_assign", t["assigned_team"], t["assigned_team"], None,
            u["employee_code"], u["employee_code"], "",
        )
        _activity(cur, t["id"], "assigned", "Ticket claimed",
                  f"{u['full_name']} claimed and is now handling this ticket.", u["employee_code"])
        _audit(cur, "ticket_self_assigned", u["employee_code"], "ticket", t["id"],
               {"assigned_to": None}, {"assigned_to": u["employee_code"]})
        requester = _email_of(cur, t["raised_by"])
        updated_row = _get_ticket(cur, t["id"])

    _notify(
        bg, requester, f"Engineer assigned - {t['id']}",
        f"Your ticket {t['id']} ({t['subject']}) has been claimed by {u['full_name']}.\n\nIT Support Team",
        "engineer_assigned", t["id"],
        idempotency_key=f"engineer_assigned:{t['id']}:{u['employee_code']}:{requester.lower()}",
    )
    _notify(
        bg, u["email"], f"Ticket claimed - {t['id']}",
        f"Hello {u['full_name']},\n\nYou have claimed ticket {t['id']} ({t['subject']}).\n\nIT Support Team",
        "engineer_notification", t["id"],
        idempotency_key=f"engineer_notification:claim:{t['id']}:{u['employee_code']}",
    )
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.post("/api/v2/tickets/{ticket_id}/claim")
def t_claim(ticket_id: str, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.self_assign"))) -> dict[str, Any]:
    return _claim_ticket_impl(ticket_id, bg, u)


@app.post("/api/v2/tickets/{ticket_id}/self-assign")
def t_self_assign(ticket_id: str, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.self_assign"))) -> dict[str, Any]:
    return _claim_ticket_impl(ticket_id, bg, u)


@app.post("/api/v2/tickets/{ticket_id}/assign")
def t_assign(
    ticket_id: str, body: AssignBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.assign"))
) -> dict[str, Any]:
    if body.team not in u["_scope"]["assign_teams"]:
        raise HTTPException(403, "That team is outside your administrative scope.")
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can be assigned.")
        cur.execute("SELECT * FROM hd_users WHERE employee_code = %s", (body.engineer_code.strip().upper(),))
        eng = cur.fetchone()
        if not eng or eng["role"] != "engineer" or not eng["is_active"] or eng["team"] != body.team:
            raise HTTPException(400, f"Select an active {body.team} engineer.")
        if t["assigned_to"] == eng["employee_code"] and t["assigned_team"] == body.team:
            raise HTTPException(409, "Ticket is already assigned to that engineer.")
        team_changed = t["assigned_team"] != body.team
        reassign = t["assigned_to"] is not None
        prev_eng = t["assigned_to"]
        reason = body.reason.strip()
        if (team_changed or reassign) and len(reason) < 5:
            raise HTTPException(400, "A reason (min 5 characters) is required when reassigning or changing team.")
        atype = "reassign" if reassign else "admin_assign"
        next_status = "Assigned"
        cur.execute(
            "UPDATE hd_tickets SET assigned_team=%s, assigned_to=%s, assignment_type=%s, status=%s, updated_at=NOW() WHERE id=%s",
            (body.team, eng["employee_code"], atype, next_status, t["id"]),
        )
        _log_assignment(
            cur, t["id"], atype, t["assigned_team"], body.team, prev_eng,
            eng["employee_code"], u["employee_code"], reason,
        )
        _activity(
            cur, t["id"], "reassigned" if reassign else "assigned",
            "Ticket reassigned" if reassign else "Ticket assigned",
            f"Assigned to {eng['full_name']} ({body.team})." + (f" Reason: {reason}" if reason else ""),
            u["employee_code"],
        )
        _audit(
            cur, "ticket_reassigned" if reassign else "ticket_assigned",
            u["employee_code"], "ticket", t["id"],
            {"team": t["assigned_team"], "engineer": prev_eng},
            {"team": body.team, "engineer": eng["employee_code"]},
        )
        requester = _email_of(cur, t["raised_by"])
        prev_eng_email = _email_of(cur, prev_eng) if prev_eng and prev_eng != eng["employee_code"] else ""
        updated_row = _get_ticket(cur, t["id"])

    event_stamp = datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    _notify(
        bg, eng["email"], f"{'Reassigned' if reassign else 'New'} ticket assigned - {t['id']}",
        f"Hello {eng['full_name']},\n\nTicket {t['id']} ({t['subject']}) has been assigned to you.\n\nIT Support Team",
        "engineer_notification", t["id"],
        idempotency_key=f"engineer_notification:assign:{t['id']}:{eng['employee_code']}:{event_stamp}",
    )
    _notify(
        bg, requester, f"{'Ticket reassigned' if reassign else 'Engineer assigned'} - {t['id']}",
        f"Your ticket {t['id']} ({t['subject']}) has been {'reassigned' if reassign else 'assigned'} to {eng['full_name']}.\n\nIT Support Team",
        "ticket_reassigned" if reassign else "engineer_assigned", t["id"],
        idempotency_key=f"assign_req:{t['id']}:{eng['employee_code']}:{event_stamp}",
    )
    if prev_eng_email:
        _notify(
            bg, prev_eng_email, f"Ticket reassigned - {t['id']}",
            f"Ticket {t['id']} ({t['subject']}) has been reassigned to {eng['full_name']}.\n\nIT Support Team",
            "ticket_reassigned", t["id"],
            idempotency_key=f"reassign_prev:{t['id']}:{prev_eng}:{event_stamp}",
        )
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.post("/api/v2/tickets/{ticket_id}/transfer")
def t_transfer(
    ticket_id: str, body: TransferBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.transfer"))
) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if u["role"] == "engineer":
            if not (_mine(u, t) or _my_queue(u, t)):
                raise HTTPException(403, "You can only transfer your own or your team's unassigned tickets.")
        elif not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can be transferred.")
        if body.team not in u["_scope"]["transfer_teams"] or body.team == t["assigned_team"]:
            raise HTTPException(403, "You cannot transfer to that team.")
        reason = body.reason.strip()
        cur.execute(
            "UPDATE hd_tickets SET assigned_team=%s, assigned_to=NULL, assignment_type='transfer', status='Open', "
            "updated_at=NOW() WHERE id=%s",
            (body.team, t["id"]),
        )
        _log_assignment(
            cur, t["id"], "transfer", t["assigned_team"], body.team, t["assigned_to"],
            None, u["employee_code"], reason,
        )
        _activity(
            cur, t["id"], "transfer", "Transferred to another team",
            f"Moved from {t['assigned_team'] or 'unrouted'} to {body.team}. Reason: {reason}",
            u["employee_code"],
        )
        _audit(
            cur, "ticket_transferred", u["employee_code"], "ticket", t["id"],
            {"team": t["assigned_team"], "engineer": t["assigned_to"]},
            {"team": body.team, "reason": reason},
        )
        requester = _email_of(cur, t["raised_by"])
    _notify(
        bg, requester, f"Ticket transferred - {t['id']}",
        f"Your ticket {t['id']} ({t['subject']}) has been transferred to the {body.team} team.\n\nIT Support Team",
        "ticket_reassigned", t["id"],
        idempotency_key=f"transfer:{t['id']}:{body.team}:{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
    )
    return {"ok": True}


@app.post("/api/v2/tickets/{ticket_id}/escalate")
def t_escalate(ticket_id: str, body: EscalateBody, u: dict = Depends(require_perm("tickets.escalate"))) -> dict[str, Any]:
    if body.suggested_team and body.suggested_team not in TEAMS:
        raise HTTPException(400, "Invalid suggested team")
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if u["role"] != "engineer" or not (_mine(u, t) or _my_queue(u, t)):
            raise HTTPException(403, "You can only escalate your own or your team's unassigned tickets.")
        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can be escalated.")
        if str(t["escalation_status"]).lower() == "pending":
            raise HTTPException(409, "This ticket already has a pending escalation.")
        reason = body.reason.strip()
        cur.execute(
            "UPDATE hd_tickets SET escalation_status='pending', escalation_type=%s, escalation_reason=%s, "
            "escalated_by=%s, escalated_at=NOW(), updated_at=NOW() WHERE id=%s",
            (body.type, reason, u["employee_code"], t["id"]),
        )
        cur.execute(
            "INSERT INTO hd_ticket_escalations (ticket_id, type, escalated_by, suggested_team, escalation_reason, previous_status) "
            "VALUES (%s,%s,%s,%s,%s,%s)",
            (t["id"], body.type, u["employee_code"], body.suggested_team, reason, t["status"]),
        )
        label = "Admin reassignment requested" if body.type == "reassignment_request" else "Escalated to Admin"
        _activity(cur, t["id"], "escalation", label, reason, u["employee_code"], internal=True)
        _audit(cur, "ticket_escalated", u["employee_code"], "ticket", t["id"], {}, {"type": body.type})
    return {"ok": True}


@app.post("/api/v2/tickets/{ticket_id}/escalation/review")
def t_review(
    ticket_id: str, body: ReviewBody, u: dict = Depends(require_perm("tickets.manage_escalations"))
) -> dict[str, Any]:
    with db() as cur:
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if str(t["escalation_status"]).lower() != "pending":
            raise HTTPException(409, "There is no pending escalation on this ticket.")
        remarks = body.remarks.strip()
        cur.execute(
            "UPDATE hd_tickets SET escalation_status=%s, updated_at=NOW() WHERE id=%s",
            (body.decision.lower(), t["id"]),
        )
        cur.execute(
            "UPDATE hd_ticket_escalations SET new_status=%s, reviewed_by=%s, review_remarks=%s, reviewed_at=NOW() "
            "WHERE id = (SELECT MAX(id) FROM hd_ticket_escalations WHERE ticket_id=%s AND new_status='Pending')",
            (body.decision, u["employee_code"], remarks, t["id"]),
        )
        _activity(
            cur, t["id"], "escalation_review", f"Escalation {body.decision.lower()}",
            remarks, u["employee_code"], internal=True,
        )
        _audit(cur, "escalation_reviewed", u["employee_code"], "ticket", t["id"], {}, {"decision": body.decision})
    return {"ok": True}


def _update_status_impl(ticket_id: str, body: StatusBody, u: dict) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if u["role"] == "engineer":
            if not _mine(u, t):
                raise HTTPException(403, "Only the assigned engineer can update the status.")
            if body.status == "Open":
                raise HTTPException(403, "Engineers can set Assigned, In Progress, On Hold, or Awaiting Inventory only.")
        elif not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can change status.")
        if body.status == t["status"]:
            raise HTTPException(409, f"Ticket is already {t['status']}.")

        # Legal transition enforcement
        allowed = STATUS_TRANSITIONS.get(t["status"], set())
        if body.status not in allowed:
            raise HTTPException(
                409,
                f"Illegal status transition: {t['status']} -> {body.status}.",
            )
        # Prevent 'Open' with an assigned engineer
        if body.status == "Open" and t["assigned_to"]:
            raise HTTPException(
                409,
                "Cannot set status to Open while an engineer is assigned. Reassign or unassign first.",
            )

        cur.execute("UPDATE hd_tickets SET status=%s, updated_at=NOW() WHERE id=%s", (body.status, t["id"]))
        _activity(
            cur, t["id"], "status", f"Status changed: {t['status']} -> {body.status}",
            body.remarks.strip(), u["employee_code"],
        )
        _audit(
            cur, "ticket_status_changed", u["employee_code"], "ticket", t["id"],
            {"status": t["status"]}, {"status": body.status},
        )
        updated_row = _get_ticket(cur, t["id"])
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.post("/api/v2/tickets/{ticket_id}/status")
def t_status_post(ticket_id: str, body: StatusBody, u: dict = Depends(require_perm("tickets.update_status"))) -> dict[str, Any]:
    return _update_status_impl(ticket_id, body, u)


@app.put("/api/v2/tickets/{ticket_id}/status")
def t_status_put(ticket_id: str, body: StatusBody, u: dict = Depends(require_perm("tickets.update_status"))) -> dict[str, Any]:
    return _update_status_impl(ticket_id, body, u)


def _update_priority_impl(ticket_id: str, body: PriorityBody, u: dict) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can change priority.")
        if body.priority == t["priority"]:
            raise HTTPException(409, f"Priority is already {t['priority']}.")
        cur.execute("UPDATE hd_tickets SET priority=%s, updated_at=NOW() WHERE id=%s", (body.priority, t["id"]))
        _activity(
            cur, t["id"], "priority", f"Priority changed: {t['priority']} -> {body.priority}",
            body.reason.strip(), u["employee_code"],
        )
        _audit(
            cur, "ticket_priority_changed", u["employee_code"], "ticket", t["id"],
            {"priority": t["priority"]}, {"priority": body.priority, "reason": body.reason.strip()},
        )
        updated_row = _get_ticket(cur, t["id"])
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.post("/api/v2/tickets/{ticket_id}/priority")
def t_priority_post(ticket_id: str, body: PriorityBody, u: dict = Depends(require_perm("tickets.change_priority"))) -> dict[str, Any]:
    return _update_priority_impl(ticket_id, body, u)


@app.put("/api/v2/tickets/{ticket_id}/priority")
def t_priority_put(ticket_id: str, body: PriorityBody, u: dict = Depends(require_perm("tickets.change_priority"))) -> dict[str, Any]:
    return _update_priority_impl(ticket_id, body, u)


@app.post("/api/v2/tickets/{ticket_id}/remarks")
def t_remark(ticket_id: str, body: RemarkBody, u: dict = Depends(require_perm("tickets.remark"))) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if u["role"] == "engineer":
            if not _is_active(t, policy) or not (_mine(u, t) or _my_queue(u, t)):
                raise HTTPException(403, "You can only comment on your own or your team's active tickets.")
        elif not _admin_scope(u, t) or t["status"] == "Closed":
            raise HTTPException(403, "You cannot comment on this ticket.")
        _activity(cur, t["id"], "remark", "Remark added", body.remark.strip(), u["employee_code"])
        cur.execute("UPDATE hd_tickets SET updated_at=NOW() WHERE id=%s", (t["id"],))
    return {"ok": True}


def _resolve_ticket_impl(ticket_id: str, body: ResolveBody, bg: BackgroundTasks, u: dict) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if u["role"] == "engineer":
            if not _mine(u, t):
                raise HTTPException(403, "Only the assigned engineer can resolve this ticket.")
        elif not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can be resolved.")
        remarks = body.resolution_remarks.strip()
        was_pending = str(t["escalation_status"]).lower() == "pending"
        cur.execute(
            "UPDATE hd_tickets SET status='Resolved', resolution_remarks=%s, resolved_by=%s, resolved_at=NOW(), "
            "escalation_status = CASE WHEN escalation_status = 'pending' THEN 'reviewed' ELSE escalation_status END, "
            "updated_at=NOW() WHERE id=%s",
            (remarks, u["employee_code"], t["id"]),
        )
        if was_pending:
            cur.execute(
                "UPDATE hd_ticket_escalations SET new_status='Reviewed', reviewed_by=%s, review_remarks='Resolved', "
                "reviewed_at=NOW() WHERE ticket_id=%s AND new_status='Pending'",
                (u["employee_code"], t["id"]),
            )
        _activity(cur, t["id"], "resolved", "Ticket resolved", remarks, u["employee_code"])
        _audit(cur, "ticket_resolved", u["employee_code"], "ticket", t["id"], {"status": t["status"]}, {"status": "Resolved"})
        requester = _email_of(cur, t["raised_by"])
        updated_row = _get_ticket(cur, t["id"])

    _notify(
        bg, requester, f"Ticket resolved - {t['id']}",
        f"Your ticket {t['id']} ({t['subject']}) has been resolved.\n\nResolution:\n{remarks}\n\nIT Support Team",
        "ticket_resolved", t["id"],
        idempotency_key=f"ticket_resolved:{t['id']}:{requester.lower()}:{jv(updated_row['resolved_at'])}",
    )
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.put("/api/v2/tickets/{ticket_id}/resolve")
def t_resolve_put(
    ticket_id: str, body: ResolveBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.resolve"))
) -> dict[str, Any]:
    return _resolve_ticket_impl(ticket_id, body, bg, u)


@app.post("/api/v2/tickets/{ticket_id}/resolve")
def t_resolve_post(
    ticket_id: str, body: ResolveBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.resolve"))
) -> dict[str, Any]:
    return _resolve_ticket_impl(ticket_id, body, bg, u)


def _close_ticket_impl(ticket_id: str, body: CloseBody, bg: BackgroundTasks, u: dict) -> dict[str, Any]:
    """
    Engineer closure: only permitted on Resolved tickets OR directly on active tickets with mandatory remarks.
    To prevent bypassing the resolve step, engineers must supply resolution_remarks of >= 10 chars AND
    the ticket must already be Resolved OR remarks >= 10 chars are provided.
    Admins can close active tickets provided they supply remarks.
    """
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)

        if t["status"] == "Closed":
            raise HTTPException(409, "Ticket is already closed.")

        provided_remarks = (body.resolution_remarks or body.remarks or "").strip()
        existing_res = (t.get("resolution_remarks") or "").strip()
        final_res_remarks = provided_remarks or existing_res

        if u["role"] == "engineer":
            if not _mine(u, t):
                raise HTTPException(403, "Only the assigned engineer can close this ticket.")
            # Enforce resolve-first UNLESS meaningful remarks are supplied
            if t["status"] != "Resolved" and len(provided_remarks) < 10:
                raise HTTPException(
                    409,
                    "Resolve the ticket first, or supply resolution remarks (min 10 characters) to close directly.",
                )
        elif u["role"] == "admin":
            if not _admin_scope(u, t):
                raise HTTPException(403, "This ticket is outside your administrative scope.")
            if t["status"] != "Resolved" and len(final_res_remarks) < 10:
                raise HTTPException(
                    409, "Provide resolution remarks (min 10 characters) or resolve the ticket before closing."
                )
        else:
            raise HTTPException(403, "You do not have permission to close tickets.")

        was_pending = str(t["escalation_status"]).lower() == "pending"

        cur.execute(
            """
            UPDATE hd_tickets
            SET status = 'Closed',
                resolution_remarks = CASE WHEN %s <> '' THEN %s ELSE resolution_remarks END,
                resolved_by = COALESCE(resolved_by, %s),
                resolved_at = COALESCE(resolved_at, NOW()),
                closed_by = %s,
                closed_at = NOW(),
                closure_main_category = %s,
                closure_subcategory = %s,
                closure_issue_type = %s,
                closure_issue_description = %s,
                escalation_status = CASE WHEN escalation_status = 'pending' THEN 'reviewed' ELSE escalation_status END,
                updated_at = NOW()
            WHERE id = %s
            """,
            (
                final_res_remarks, final_res_remarks, u["employee_code"], u["employee_code"],
                body.main_category, body.subcategory, body.specific_issue_type,
                body.issue_description, t["id"],
            ),
        )
        if was_pending:
            cur.execute(
                "UPDATE hd_ticket_escalations SET new_status='Reviewed', reviewed_by=%s, review_remarks='Closed', "
                "reviewed_at=NOW() WHERE ticket_id=%s AND new_status='Pending'",
                (u["employee_code"], t["id"]),
            )
        closure_summary = (
            f"Category: {body.main_category} | Subcategory: {body.subcategory} | "
            f"Issue: {body.specific_issue_type} | Description: {body.issue_description} | "
            f"Resolution: {final_res_remarks}"
        )
        _activity(cur, t["id"], "closed", "Ticket closed", closure_summary, u["employee_code"])
        _audit(
            cur, "ticket_closed", u["employee_code"], "ticket", t["id"],
            {"status": t["status"]}, {
                "status": "Closed", "closed_by_role": u["role"],
                "main_category": body.main_category, "subcategory": body.subcategory,
                "specific_issue_type": body.specific_issue_type,
                "issue_description": body.issue_description,
            },
        )
        requester = _email_of(cur, t["raised_by"])
        updated_row = _get_ticket(cur, t["id"])

    _notify(
        bg, requester, f"Ticket closed - {t['id']}",
        f"Your ticket {t['id']} ({t['subject']}) has been closed.\n\n"
        + (f"Resolution Summary:\n{final_res_remarks}\n\n" if final_res_remarks else "")
        + "IT Support Team",
        "ticket_closed", t["id"],
        idempotency_key=f"ticket_closed:{t['id']}:{requester.lower()}:{jv(updated_row['closed_at'])}",
    )
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.put("/api/v2/tickets/{ticket_id}/close")
def t_close_put(
    ticket_id: str, body: CloseBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.close"))
) -> dict[str, Any]:
    return _close_ticket_impl(ticket_id, body, bg, u)


@app.post("/api/v2/tickets/{ticket_id}/close")
def t_close_post(
    ticket_id: str, body: CloseBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.close"))
) -> dict[str, Any]:
    return _close_ticket_impl(ticket_id, body, bg, u)


def _reopen_ticket_impl(ticket_id: str, body: ReopenBody, bg: BackgroundTasks, u: dict) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)
        if not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")
        if t["status"] not in ("Resolved", "Closed"):
            raise HTTPException(409, "Only resolved or closed tickets can be reopened.")
        next_status = "Assigned" if t["assigned_to"] else "Open"
        reason = body.reason.strip()
        cur.execute(
            "UPDATE hd_tickets SET status=%s, reopened_by=%s, reopened_at=NOW(), reopen_reason=%s, "
            "updated_at=NOW() WHERE id=%s",
            (next_status, u["employee_code"], reason, t["id"]),
        )
        _activity(cur, t["id"], "reopened", "Ticket reopened by Admin", reason, u["employee_code"])
        _audit(
            cur, "ticket_reopened", u["employee_code"], "ticket", t["id"],
            {"status": t["status"]}, {"status": next_status, "reason": reason},
        )
        requester = _email_of(cur, t["raised_by"])
        updated_row = _get_ticket(cur, t["id"])

    _notify(
        bg, requester, f"Ticket reopened - {t['id']}",
        f"Your ticket {t['id']} ({t['subject']}) has been reopened.\n\nReason: {reason}\n\nIT Support Team",
        "ticket_reopened", t["id"],
        idempotency_key=f"ticket_reopened:{t['id']}:{datetime.now(timezone.utc).strftime('%Y%m%d%H%M%S')}",
    )
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.post("/api/v2/tickets/{ticket_id}/reopen")
def t_reopen_post(
    ticket_id: str, body: ReopenBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.reopen"))
) -> dict[str, Any]:
    return _reopen_ticket_impl(ticket_id, body, bg, u)


@app.put("/api/v2/tickets/{ticket_id}/reopen")
def t_reopen_put(
    ticket_id: str, body: ReopenBody, bg: BackgroundTasks, u: dict = Depends(require_perm("tickets.reopen"))
) -> dict[str, Any]:
    return _reopen_ticket_impl(ticket_id, body, bg, u)


# ---------------------------------------------------------------------------
# Inventory ticket processing
# ---------------------------------------------------------------------------
def _inventory_update_impl(ticket_id: str, body: InventoryUpdateBody, bg: BackgroundTasks, u: dict) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        t = _get_ticket(cur, ticket_id, lock=True)
        _check_visible(u, t)

        if t["assigned_team"] != "Inventory" and t["ticket_type"] != "NEW_ASSET_REQUEST":
            raise HTTPException(400, "This endpoint is only for Inventory Team tickets.")

        if u["role"] == "engineer":
            if u.get("team") != "Inventory" or not (_mine(u, t) or _my_queue(u, t)):
                raise HTTPException(403, "Only authorized Inventory Team engineers handling this ticket can update it.")
        elif not _admin_scope(u, t):
            raise HTTPException(403, "This ticket is outside your administrative scope.")

        if not _is_active(t, policy):
            raise HTTPException(409, "Only active tickets can be processed.")

        changes: dict[str, Any] = {}

        # Status transition (validated)
        if body.status and body.status != t["status"]:
            allowed = STATUS_TRANSITIONS.get(t["status"], set())
            if body.status not in allowed:
                raise HTTPException(409, f"Illegal status transition: {t['status']} -> {body.status}.")
            if body.status == "Open" and t["assigned_to"]:
                raise HTTPException(409, "Cannot set status to Open while an engineer is assigned.")
            changes["status"] = body.status

        # Availability / inventory status
        if body.availability:
            inv_map = {"available": "Available", "unavailable": "Unavailable", "pending_check": "Pending Check"}
            changes["inventory_status"] = inv_map[body.availability]

        # Allocation to the requester
        allocated: dict[str, Any] = {}
        if body.assign_asset:
            if not body.asset_code:
                raise HTTPException(400, "asset_code is required when assign_asset is true.")
            cur.execute(
                "SELECT * FROM hd_assets WHERE UPPER(asset_code) = UPPER(%s) FOR UPDATE",
                (body.asset_code,),
            )
            asset = cur.fetchone()
            if not asset:
                raise HTTPException(404, "Asset not found.")
            already_theirs = asset["status"] == "Assigned" and asset["assigned_to"] == t["raised_by"]
            if asset["status"] not in ("Available", "Recovered") and not already_theirs:
             raise HTTPException(409, f"Asset {asset['asset_code']} is not available (status: {asset['status']}).")
            cur.execute(
                "UPDATE hd_assets SET status='Assigned', assigned_to=%s, assigned_at=NOW(), assigned_by=%s, updated_at=NOW() "
                "WHERE asset_code=%s",
                (t["raised_by"], u["employee_code"], asset["asset_code"]),
            )
            cur.execute(
                "INSERT INTO hd_asset_history (asset_code, action, employee_code, previous_employee, remarks, performed_by) "
                "VALUES (%s, 'allocated', %s, %s, %s, %s)",
                (asset["asset_code"], t["raised_by"], asset["assigned_to"],
                 body.remarks or "Allocated via inventory ticket", u["employee_code"]),
            )
            changes["allocated_asset_code"] = asset["asset_code"]
            changes["allocated_serial_number"] = asset["serial_number"]
            allocated = {"asset_code": asset["asset_code"], "serial_number": asset["serial_number"]}

        # Replacement recommendation workflow
        if body.replacement_action:
            ra = body.replacement_action
            if ra == "recommend_repair":
                changes["replacement_recommendation"] = "repair"
            elif ra == "recommend_replacement":
                changes["replacement_recommendation"] = "replacement"
            elif ra == "approve_replacement":
                if u["role"] != "admin":
                    raise HTTPException(403, "Only an admin can approve a replacement.")
                changes["replacement_recommendation"] = "approved"
                changes["replacement_approved_by"] = u["employee_code"]
                changes["replacement_approval_remarks"] = body.replacement_remarks.strip()
                # Timestamp handled separately
            elif ra == "reject_replacement":
                if u["role"] != "admin":
                    raise HTTPException(403, "Only an admin can reject a replacement.")
                changes["replacement_recommendation"] = "rejected"
                changes["replacement_approval_remarks"] = body.replacement_remarks.strip()

        if changes:
            set_sql = ", ".join(f"{k} = %s" for k in changes.keys())
            cur.execute(
                f"UPDATE hd_tickets SET {set_sql}, updated_at=NOW() WHERE id = %s",
                tuple(changes.values()) + (t["id"],),
            )
            if body.replacement_action == "approve_replacement":
                cur.execute("UPDATE hd_tickets SET replacement_approved_at=NOW() WHERE id=%s", (t["id"],))

        # Activity log
        detail_parts = []
        if "status" in changes:
            detail_parts.append(f"status={changes['status']}")
        if "inventory_status" in changes:
            detail_parts.append(f"availability={changes['inventory_status']}")
        if allocated:
            detail_parts.append(f"allocated={allocated['asset_code']}")
        if body.replacement_action:
            detail_parts.append(f"replacement={body.replacement_action}")
        if detail_parts:
            _activity(
                cur, t["id"], "inventory_update", "Inventory processed",
                "; ".join(detail_parts) + (f" | {body.remarks}" if body.remarks else ""),
                u["employee_code"],
            )

        _audit(
            cur, "inventory_ticket_updated", u["employee_code"], "ticket", t["id"], {}, changes,
        )
        requester_email = _email_of(cur, t["raised_by"])
        updated_row = _get_ticket(cur, t["id"])

    if allocated:
        _notify(
            bg, requester_email, f"Asset allocated - {t['id']}",
            f"Your asset request {t['id']} ({t['subject']}) has been fulfilled.\n\n"
            f"Asset Code: {allocated['asset_code']}\nSerial: {allocated['serial_number']}\n\n"
            "IT Support Team",
            "asset_allocated", t["id"],
            idempotency_key=f"asset_allocated:{t['id']}:{allocated['asset_code']}",
        )
    return {"ok": True, "ticket": ticket_out(updated_row, u, policy)}


@app.post("/api/v2/tickets/{ticket_id}/inventory-update")
def t_inventory_update(
    ticket_id: str, body: InventoryUpdateBody, bg: BackgroundTasks,
    u: dict = Depends(require_perm("tickets.inventory_process")),
) -> dict[str, Any]:
    return _inventory_update_impl(ticket_id, body, bg, u)


# ---------------------------------------------------------------------------
# Asset management
# ---------------------------------------------------------------------------
@app.get("/api/v2/assets")
def list_assets(u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "SELECT a.*, au.full_name AS assigned_to_name, cu.full_name AS created_by_name "
            "FROM hd_assets a LEFT JOIN hd_users au ON au.employee_code = a.assigned_to "
            "LEFT JOIN hd_users cu ON cu.employee_code = a.created_by "
            "ORDER BY a.created_at DESC, a.asset_code"
        )
        rows = cur.fetchall()
    return {"assets": [clean(r) for r in rows]}



@app.get("/api/v2/assets/my")
@app.get("/api/v2/assets/mine")
@app.get("/api/v2/assets/me")
@app.get("/api/v2/my-assets")
def list_my_assets(u: dict = Depends(require_perm("assets.view_own"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "SELECT asset_code, serial_number, asset_type, brand, model, specifications, "
            "status, assigned_at FROM hd_assets "
            "WHERE assigned_to = %s AND status = 'Assigned' "
            "ORDER BY assigned_at DESC NULLS LAST, asset_code",
            (u["employee_code"],),
        )
        rows = [clean(r) for r in cur.fetchall()]
    return {"assets": rows}

@app.post("/api/v2/assets", status_code=201)
def create_asset(body: AssetCreate, u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    with db() as cur:
        try:
            cur.execute(
                "INSERT INTO hd_assets (asset_code, serial_number, asset_type, brand, model, specifications, created_by) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (body.asset_code, body.serial_number, body.asset_type, body.brand, body.model,
                 body.specifications, u["employee_code"]),
            )
        except psycopg2.errors.UniqueViolation as exc:
            con_msg = str(getattr(exc, "diag", None).message_primary or exc)
            if "hd_assets_serial_uq" in con_msg or "serial_number" in con_msg:
                raise HTTPException(409, "Serial number already exists.") from exc
            raise HTTPException(409, "Asset code already exists.") from exc
        cur.execute(
            "INSERT INTO hd_asset_history (asset_code, action, remarks, performed_by) VALUES (%s, 'created', '', %s)",
            (body.asset_code, u["employee_code"]),
        )
        _audit(cur, "asset_created", u["employee_code"], "asset", body.asset_code, {}, body.model_dump())
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s", (body.asset_code,))
        row = cur.fetchone()
    return {"asset": clean(row)}


@app.patch("/api/v2/assets/{asset_code}")
def patch_asset(asset_code: str, body: AssetPatch, u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(400, "Nothing to update.")
    with db() as cur:
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s FOR UPDATE", (asset_code,))
        before = cur.fetchone()
        if not before:
            raise HTTPException(404, "Asset not found.")
        set_sql = ", ".join(f"{k} = %s" for k in updates.keys())
        if before["status"] == "Assigned" and "status" in updates:
            raise HTTPException(409, "Recover the asset before changing its status.")
        try:
            cur.execute(
                f"UPDATE hd_assets SET {set_sql}, updated_at = NOW() WHERE asset_code = %s",
                tuple(updates.values()) + (asset_code,),
            )
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(409, "Serial number already exists.") from exc
        _audit(cur, "asset_updated", u["employee_code"], "asset", asset_code, dict(before), updates)
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s", (asset_code,))
        row = cur.fetchone()
    return {"asset": clean(row)}


@app.post("/api/v2/assets/{asset_code}/assign")
def assign_asset(asset_code: str, body: AssetAction, u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    if not body.employee_code:
        raise HTTPException(400, "employee_code is required.")
    code = body.employee_code.strip().upper()
    with db() as cur:
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s FOR UPDATE", (asset_code,))
        asset = cur.fetchone()
        if not asset:
            raise HTTPException(404, "Asset not found.")
        if asset["status"] not in ("Available", "Recovered"):
            raise HTTPException(409, f"Asset cannot be assigned (status: {asset['status']}).")
        cur.execute("SELECT employee_code FROM hd_users WHERE employee_code = %s AND is_active", (code,))
        if not cur.fetchone():
            raise HTTPException(404, "Employee not found.")
        cur.execute(
            "UPDATE hd_assets SET status='Assigned', assigned_to=%s, assigned_at=NOW(), assigned_by=%s, updated_at=NOW() "
            "WHERE asset_code=%s",
            (code, u["employee_code"], asset_code),
        )
        cur.execute(
            "INSERT INTO hd_asset_history (asset_code, action, employee_code, previous_employee, remarks, performed_by) "
            "VALUES (%s, 'assigned', %s, %s, %s, %s)",
            (asset_code, code, asset["assigned_to"], body.remarks, u["employee_code"]),
        )
        _audit(cur, "asset_assigned", u["employee_code"], "asset", asset_code,
               {"assigned_to": asset["assigned_to"]}, {"assigned_to": code})
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s", (asset_code,))
        row = cur.fetchone()
    return {"asset": clean(row)}


@app.post("/api/v2/assets/{asset_code}/recover")
def recover_asset(asset_code: str, body: AssetAction, u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    new_status = body.condition or "Recovered"
    if new_status not in ASSET_STATUS_EDITABLE:
        raise HTTPException(400, f"Condition must be one of {ASSET_STATUS_EDITABLE}.")
    with db() as cur:
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s FOR UPDATE", (asset_code,))
        asset = cur.fetchone()
        if not asset:
            raise HTTPException(404, "Asset not found.")
        if asset["status"] != "Assigned":
            raise HTTPException(409, "Only assigned assets can be recovered.")
        cur.execute(
            "UPDATE hd_assets SET status=%s, assigned_to=NULL, recovered_at=NOW(), recovered_by=%s, updated_at=NOW() "
            "WHERE asset_code=%s",
            (new_status, u["employee_code"], asset_code),
        )
        cur.execute(
            "INSERT INTO hd_asset_history (asset_code, action, previous_employee, remarks, performed_by) "
            "VALUES (%s, 'recovered', %s, %s, %s)",
            (asset_code, asset["assigned_to"], body.remarks, u["employee_code"]),
        )
        _audit(cur, "asset_recovered", u["employee_code"], "asset", asset_code,
               {"assigned_to": asset["assigned_to"], "status": asset["status"]},
               {"assigned_to": None, "status": new_status})
        cur.execute("SELECT * FROM hd_assets WHERE asset_code = %s", (asset_code,))
        row = cur.fetchone()
    return {"asset": clean(row)}


@app.post("/api/v2/assets/bulk")
def bulk_create_assets(body: AssetBulk, u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    created, skipped = 0, 0
    with db() as cur:
        for a in body.assets:
            try:
                ac = AssetCreate(**a)
            except ValidationError:
                skipped += 1
                continue
            try:
                cur.execute(
                    "INSERT INTO hd_assets (asset_code, serial_number, asset_type, brand, model, specifications, created_by) "
                    "VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                    (ac.asset_code, ac.serial_number, ac.asset_type, ac.brand, ac.model,
                     ac.specifications, u["employee_code"]),
                )
                if cur.rowcount:
                    created += 1
                else:
                    skipped += 1
            except Exception:
                skipped += 1
    return {"created": created, "skipped": skipped}


# ---------------------------------------------------------------------------
# SLA policy
# ---------------------------------------------------------------------------
@app.get("/api/v2/sla-policy")
def get_sla(u: dict = Depends(current_user)) -> dict[str, Any]:
    with db() as cur:
        return {"policy": {**_get_sla_policy(cur), **_sla_config(cur)}}


@app.put("/api/v2/sla-policy")
def update_sla(body: SlaPolicyUpdate, u: dict = Depends(require_perm("sla.manage"))) -> dict[str, Any]:
    with db() as cur:
        # ---- old overdue-threshold part (unchanged behaviour) ----
        if body.pending_threshold_hours is not None:
            cur.execute(
                "UPDATE hd_sla_policies SET pending_threshold_hours=%s, pending_statuses=COALESCE(%s, pending_statuses), "
                "response_sla_hours=COALESCE(%s, response_sla_hours), "
                "resolution_sla_days=COALESCE(%s, resolution_sla_days), updated_by=%s, updated_at=NOW() WHERE id=1",
                (
                    body.pending_threshold_hours,
                    Json(body.pending_statuses) if body.pending_statuses else None,
                    Json(body.response_sla_hours) if body.response_sla_hours else None,
                    Json(body.resolution_sla_days) if body.resolution_sla_days else None,
                    u["employee_code"],
                ),
            )

        # ---- admin-configurable SLA categories + ticket-type rules ----
        updated_open = 0
        if body.categories is not None:
            cats = body.categories
            if not cats:
                raise HTTPException(400, "At least one SLA category is required.")
            ids = [c.id for c in cats]
            names = [c.name.lower() for c in cats]
            if len(set(ids)) != len(ids):
                raise HTTPException(400, "Duplicate SLA category id.")
            if len(set(names)) != len(names):
                raise HTTPException(400, "Duplicate SLA category name.")
            by_id = {c.id: c for c in cats}
            default = by_id.get(body.default_sla_id or "")
            if not default or not default.is_active:
                raise HTTPException(400, "Choose an active default SLA category.")
            rules = body.rules or []
            for r in rules:
                c = by_id.get(r.sla_id)
                if not c or not c.is_active:
                    raise HTTPException(400, f"Rule for '{r.category}' uses an inactive or unknown SLA category.")

            before = _sla_config(cur)
            for c in cats:
                cur.execute(
                    """
                    INSERT INTO hd_sla_categories (id, name, resolution_hours, warn_hours, is_active)
                    VALUES (%s, %s, %s, %s, %s)
                    ON CONFLICT (id) DO UPDATE SET
                        name = EXCLUDED.name, resolution_hours = EXCLUDED.resolution_hours,
                        warn_hours = EXCLUDED.warn_hours, is_active = EXCLUDED.is_active,
                        is_deleted = FALSE, updated_at = NOW()
                    """,
                    (c.id, c.name, c.resolution_hours, c.warn_hours, c.is_active),
                )
            # removed categories are soft-deleted (old tickets still reference them)
            cur.execute(
                "UPDATE hd_sla_categories SET is_deleted = TRUE, is_active = FALSE, is_default = FALSE, updated_at = NOW() "
                "WHERE NOT (id = ANY(%s))",
                (ids,),
            )
            cur.execute("UPDATE hd_sla_categories SET is_default = (id = %s)", (default.id,))
            cur.execute("DELETE FROM hd_sla_rules")
            for r in rules:
                cur.execute(
                    "INSERT INTO hd_sla_rules (issue_type, category, sla_id) VALUES (%s, %s, %s) "
                    "ON CONFLICT (issue_type, category) DO UPDATE SET sla_id = EXCLUDED.sla_id",
                    (r.issue_type.strip(), r.category.strip(), r.sla_id),
                )

            if body.apply_to_open_tickets:
                cur.execute(
                    "SELECT id, issue_type, subcategory FROM hd_tickets WHERE status NOT IN ('Resolved','Closed')"
                )
                for t in cur.fetchall():
                    s = _resolve_sla(cur, t["issue_type"], t["subcategory"])
                    if not s:
                        continue
                    cur.execute(
                        "UPDATE hd_tickets SET sla_category=%s, sla_resolution_hours=%s, sla_warn_hours=%s, "
                        "sla_due_at = created_at + make_interval(hours => %s) WHERE id=%s",
                        (s["name"], s["resolution_hours"], s["warn_hours"], s["resolution_hours"], t["id"]),
                    )
                    updated_open += 1

            _audit(cur, "sla_policy_updated", u["employee_code"], "settings", "sla", before,
                   {**_sla_config(cur), "apply_to_open_tickets": body.apply_to_open_tickets, "open_tickets_updated": updated_open})
        else:
            _audit(cur, "sla_policy_updated", u["employee_code"], "settings", "sla", {},
                   body.model_dump(exclude={"categories", "rules"}))
    return {"ok": True, "open_tickets_updated": updated_open}

# ---------------------------------------------------------------------------
# Category config management
# ---------------------------------------------------------------------------
@app.get("/api/v2/category-configs")
def list_category_configs(u: dict = Depends(require_perm("categories.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute("SELECT * FROM hd_category_configs ORDER BY category, subcategory")
        rows = [clean(r) for r in cur.fetchall()]
    return {"configs": rows}


@app.post("/api/v2/category-configs", status_code=201)
def create_category_config(body: CategoryRuleBody, u: dict = Depends(require_perm("categories.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "INSERT INTO hd_category_configs (issue_type, category, subcategory, assigned_team, default_priority, is_active) "
            "VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT (category, subcategory) DO UPDATE SET "
            "issue_type=EXCLUDED.issue_type, assigned_team=EXCLUDED.assigned_team, "
            "default_priority=EXCLUDED.default_priority, is_active=EXCLUDED.is_active, updated_at=NOW() "
            "RETURNING *",
            (body.issue_type, body.category, body.subcategory, body.assigned_team,
             body.default_priority, body.is_active),
        )
        row = clean(cur.fetchone())
        _audit(cur, "category_config_upserted", u["employee_code"], "category", row["id"], {}, body.model_dump())
    return {"config": row}


@app.delete("/api/v2/category-configs/{config_id}")
def delete_category_config(config_id: int, u: dict = Depends(require_perm("categories.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute("UPDATE hd_category_configs SET is_active=FALSE, updated_at=NOW() WHERE id=%s RETURNING id", (config_id,))
        if not cur.fetchone():
            raise HTTPException(404, "Config not found.")
        _audit(cur, "category_config_deactivated", u["employee_code"], "category", config_id, {}, {})
    return {"ok": True}


# ---------------------------------------------------------------------------
# Email log
# ---------------------------------------------------------------------------
@app.get("/api/v2/email-log")
def list_email_log(limit: int = Query(default=200, ge=1, le=1000), u: dict = Depends(require_perm("emails.view"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "SELECT id, ticket_id, recipient, email_type, subject, status, error_message, idempotency_key, "
            "retry_count, sent_at FROM hd_email_log ORDER BY id DESC LIMIT %s",
            (limit,),
        )
        rows = [clean(r) for r in cur.fetchall()]
    return {"emails": rows}


@app.get("/api/v2/audit-logs")
@app.get("/api/v2/audit-log")
def list_audit_log(limit: int = Query(default=200, ge=1, le=1000), u: dict = Depends(require_perm("audit.view"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "SELECT l.*, p.full_name AS performed_by_name "
            "FROM hd_audit_log l LEFT JOIN hd_users p ON p.employee_code = l.performed_by "
            "ORDER BY l.id DESC LIMIT %s",
            (limit,),
        )
        rows = [clean(r) for r in cur.fetchall()]
    return {"logs": rows, "audit": rows}


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------
@app.get("/api/v2/engineers")
def list_eligible_engineers(
    team: str | None = Query(default=None, max_length=40),
    u: dict = Depends(require_perm("tickets.assign")),
) -> dict[str, Any]:
    """Engineers in the admin's scope (optionally one team)."""
    allowed = u["_scope"]["assign_teams"]
    if team:
        if team not in TEAMS:
            raise HTTPException(400, "Invalid support team.")
        if team not in allowed:
            raise HTTPException(403, "You cannot view assignable engineers for this team.")
        teams = [team]
    else:
        teams = allowed
    with db() as cur:
        cur.execute(
            "SELECT employee_code, full_name, email, role, team, is_active FROM hd_users "
            "WHERE role = 'engineer' AND team = ANY(%s) "
            "ORDER BY team, full_name, employee_code",
            (teams,),
        )
        engineers = [clean(row) for row in cur.fetchall()]
    return {"team": team, "engineers": engineers}

@app.get("/api/v2/assets/stats")
def asset_stats(u: dict = Depends(require_perm("assets.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute("SELECT status, COUNT(*) AS n FROM hd_assets GROUP BY status")
        c = {r["status"]: int(r["n"]) for r in cur.fetchall()}
    return {
        "total": sum(c.values()),
        "assigned": c.get("Assigned", 0),
        "available": c.get("Available", 0),
        "recovered": c.get("Recovered", 0),
        "unassigned": c.get("Available", 0) + c.get("Recovered", 0),
        "under_repair": c.get("Faulty", 0),
        "retired": c.get("Retired", 0),
    }
@app.get("/api/v2/users/stats")
def users_stats(u: dict = Depends(require_perm("users.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            """
            SELECT
              COUNT(*) AS total,
              COUNT(*) FILTER (WHERE is_active) AS active,
              COUNT(*) FILTER (WHERE NOT is_active) AS inactive,
              COUNT(*) FILTER (WHERE EXISTS (
                  SELECT 1 FROM hd_assets a
                  WHERE a.assigned_to = hd_users.employee_code AND a.status = 'Assigned'
              )) AS with_assets
            FROM hd_users
            """
        )
        r = cur.fetchone()
    total = int(r["total"])
    with_assets = int(r["with_assets"])
    return {
        "total": total,
        "active": int(r["active"]),
        "inactive": int(r["inactive"]),
        "with_assets": with_assets,
        "without_assets": total - with_assets,
    }

@app.get("/api/v2/users")
def list_users(u: dict = Depends(require_perm("users.manage"))) -> dict[str, Any]:
    with db() as cur:
        cur.execute(
            "SELECT employee_code, full_name, email, phone, role, team, admin_type, designation, "
            "department, reporting_manager, office_location, is_active, created_at, updated_at "
            "FROM hd_users ORDER BY created_at DESC"
        )
        rows = [clean(r) for r in cur.fetchall()]
    return {"users": rows}


@app.post("/api/v2/users", status_code=201)
def create_user(body: UserCreate, u: dict = Depends(require_perm("users.manage"))) -> dict[str, Any]:
    if body.role == "admin" and "users.create_admin" not in u["_perms"]:
        raise HTTPException(403, "Only an operations/inventory admin can create another admin.")
    if body.role == "engineer" and not body.team:
        raise HTTPException(400, "Engineer must have a team.")
    if body.team and body.team not in TEAMS:
        raise HTTPException(400, "Invalid team.")
    if body.admin_type and body.admin_type not in ADMIN_TYPES:
        raise HTTPException(400, "Invalid admin type.")
    if body.role == "admin" and not body.admin_type:
        raise HTTPException(400, "Admin must have an admin type.")
    salt, digest = hash_password(body.password)
    with db() as cur:
        try:
            cur.execute(
                """
                INSERT INTO hd_users (
                    employee_code, full_name, email, phone, role, team, admin_type,
                    designation, department, reporting_manager, office_location,
                    password_salt, password_hash, force_change
                ) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, TRUE)
                RETURNING employee_code, full_name, email, phone, role, team, admin_type,
                          designation, department, reporting_manager, office_location, is_active
                """,
                (
                    body.employee_code, body.full_name, body.email, body.phone, body.role,
                    body.team, body.admin_type, body.designation, body.department,
                    body.reporting_manager, body.office_location, salt, digest,
                ),
            )
            row = clean(cur.fetchone())
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(409, "Employee code or email already exists.") from exc
        _audit(cur, "user_created", u["employee_code"], "user", body.employee_code,
               {}, {k: v for k, v in body.model_dump().items() if k != "password"})
    return {"user": row}


@app.patch("/api/v2/users/{employee_code}")
def patch_user(employee_code: str, body: UserPatch, u: dict = Depends(require_perm("users.manage"))) -> dict[str, Any]:
    code = employee_code.strip().upper()
    updates = {k: v for k, v in body.model_dump().items() if v is not None}
    if not updates:
        raise HTTPException(400, "Nothing to update.")
    with db() as cur:
        cur.execute("SELECT * FROM hd_users WHERE employee_code = %s FOR UPDATE", (code,))
        before = cur.fetchone()
        if not before:
            raise HTTPException(404, "User not found.")
        if body.role == "admin" and "users.create_admin" not in u["_perms"]:
            raise HTTPException(403, "Only an operations/inventory admin can promote to admin.")
        set_sql = ", ".join(f"{k} = %s" for k in updates.keys())
        try:
            cur.execute(
                f"UPDATE hd_users SET {set_sql}, updated_at = NOW() WHERE employee_code = %s",
                tuple(updates.values()) + (code,),
            )
        except psycopg2.errors.UniqueViolation as exc:
            raise HTTPException(409, "Email already in use.") from exc
        _safe_before = {k: v for k, v in dict(before).items() if k not in ("password_salt", "password_hash", "avatar_base64")}
        _audit(cur, "user_updated", u["employee_code"], "user", code, _safe_before, updates)
        cur.execute(f"SELECT {_PROFILE_COLS} FROM hd_users WHERE employee_code = %s", (code,))
        row = clean(cur.fetchone())
    return {"user": row}


@app.post("/api/v2/users/{employee_code}/deactivate")
def deactivate_user(employee_code: str, body: ReasonBody, u: dict = Depends(require_perm("users.manage"))) -> dict[str, Any]:
    code = employee_code.strip().upper()
    if code == u["employee_code"]:
        raise HTTPException(400, "You cannot deactivate yourself.")
    with db() as cur:
        cur.execute(
            "UPDATE hd_users SET is_active=FALSE, deactivated_at=NOW(), deactivated_reason=%s, updated_at=NOW() "
            "WHERE employee_code=%s AND is_active RETURNING employee_code",
            (body.reason.strip(), code),
        )
        if not cur.fetchone():
            raise HTTPException(404, "Active user not found.")
        cur.execute("DELETE FROM hd_sessions WHERE employee_code = %s", (code,))
        _audit(cur, "user_deactivated", u["employee_code"], "user", code, {}, {"reason": body.reason.strip()})
    return {"ok": True}


@app.post("/api/v2/users/{employee_code}/activate")
def activate_user(employee_code: str, u: dict = Depends(require_perm("users.manage"))) -> dict[str, Any]:
    code = employee_code.strip().upper()
    with db() as cur:
        cur.execute(
            "UPDATE hd_users SET is_active=TRUE, deactivated_at=NULL, deactivated_reason='', updated_at=NOW() "
            "WHERE employee_code=%s AND NOT is_active RETURNING employee_code",
            (code,),
        )
        if not cur.fetchone():
            raise HTTPException(404, "Inactive user not found.")
        _audit(cur, "user_activated", u["employee_code"], "user", code, {}, {})
    return {"ok": True}


@app.post("/api/v2/users/{employee_code}/reset-password")
def admin_reset_password(
    employee_code: str, body: AdminResetBody | None = None, u: dict = Depends(require_perm("users.manage"))
) -> dict[str, Any]:
    code = employee_code.strip().upper()
    if code == u["employee_code"]:
        raise HTTPException(400, "Use 'Change Password' in your own profile to change your password.")
    new_pw = (body.new_password if body else None) or _temp_password()
    with db() as cur:
        cur.execute("SELECT role FROM hd_users WHERE employee_code = %s FOR UPDATE", (code,))
        row = cur.fetchone()
        if not row:
            raise HTTPException(404, "User not found.")
        if row["role"] == "admin" and "users.create_admin" not in u["_perms"]:
            raise HTTPException(403, "Only an operations/inventory admin can reset another admin's password.")
        salt, digest = hash_password(new_pw)
        cur.execute(
            "UPDATE hd_users SET password_salt=%s, password_hash=%s, force_change=TRUE, updated_at=NOW() WHERE employee_code=%s",
            (salt, digest, code),
        )
        cur.execute("DELETE FROM hd_sessions WHERE employee_code = %s", (code,))
        _audit(cur, "password_reset_by_admin", u["employee_code"], "user", code)
    return {"ok": True, "temporary_password": new_pw}

CLOSURE_TAXONOMY: list[dict[str, Any]] = [
    {"name": "Hardware", "subcategories": [
        {"name": "Laptop/Desktop", "issues": ["Not powering on", "Overheating", "Slow performance", "Hard disk failure", "RAM issue", "Motherboard failure"]},
        {"name": "Keyboard/Mouse", "issues": ["Keys not working", "Cursor not moving", "Wireless connectivity", "Physical damage"]},
        {"name": "Monitor/Display", "issues": ["No display", "Flickering", "Dead pixels", "Cable/port issue"]},
        {"name": "Battery/Charger", "issues": ["Battery not charging", "Battery drains fast", "Charger faulty", "Adapter replaced"]},
        {"name": "Printer", "issues": ["Paper jam", "Not printing", "Driver issue", "Toner/cartridge"]},
    ]},
    {"name": "Software", "subcategories": [
        {"name": "Operating System", "issues": ["Windows crash/BSOD", "Boot failure", "Update failure", "Reinstallation"]},
        {"name": "Application Issue", "issues": ["Installation failed", "Application crashing", "License/activation", "Compatibility issue"]},
        {"name": "Microsoft Office", "issues": ["Outlook not opening", "Excel/Word crash", "Sign-in issue", "Mailbox full"]},
        {"name": "Login/Access Issue", "issues": ["Password reset", "Account locked", "Access permission", "MFA issue"]},
    ]},
    {"name": "Network", "subcategories": [
        {"name": "Wi-Fi", "issues": ["Cannot connect", "Weak signal", "Frequent disconnection", "Authentication failure"]},
        {"name": "VPN", "issues": ["Cannot connect", "Frequent disconnection", "Client issue", "Access denied"]},
        {"name": "LAN/Ethernet", "issues": ["No link", "Port faulty", "Cable faulty", "IP conflict"]},
        {"name": "Internet Connectivity", "issues": ["No internet", "Slow internet", "DNS issue", "ISP outage"]},
        {"name": "VoIP/IP Phone", "issues": ["No dial tone", "Audio quality", "Registration failure"]},
        {"name": "CCTV/Camera", "issues": ["Camera offline", "No recording", "Image quality"]},
    ]},
    {"name": "Security / SOC", "subcategories": [
        {"name": "Phishing / Suspicious Email", "issues": ["Phishing reported", "Spam/suspicious link", "Mailbox compromised"]},
        {"name": "Malware / Virus", "issues": ["Virus detected", "Ransomware", "Unwanted software", "Antivirus not updating"]},
        {"name": "Account / Access", "issues": ["Unauthorised access", "Account locked", "Privilege change"]},
        {"name": "Data Leak Concern", "issues": ["Data sent to wrong recipient", "Lost/stolen device"]},
    ]},
    {"name": "Inventory", "subcategories": [
        {"name": "New Asset Request", "issues": ["Laptop", "Charger", "Phone", "Keyboard", "Mouse", "Pendrive"]},
        {"name": "Replacement", "issues": ["Faulty asset replaced", "End of life replacement"]},
    ]},
    {"name": "IT Infrastructure", "subcategories": [
        {"name": "Server", "issues": ["Server down", "Disk full", "Performance issue"]},
        {"name": "Backup", "issues": ["Backup failed", "Restore request"]},
    ]},
    {"name": "Other", "subcategories": [
        {"name": "General", "issues": ["General query", "Access request"]},
    ]},
]


@app.get("/api/v2/closure-taxonomy")
def closure_taxonomy(_: dict = Depends(current_user)) -> dict[str, Any]:
    return {"categories": CLOSURE_TAXONOMY}

# ---------------------------------------------------------------------------
# Dashboard analytics (lightweight)
# ---------------------------------------------------------------------------
@app.get("/api/v2/analytics/tickets")
def analytics_tickets(
    date_from: str | None = Query(default=None, max_length=10),
    date_to: str | None = Query(default=None, max_length=10),
    main_category: str | None = Query(default=None, max_length=80),
    subcategory: str | None = Query(default=None, max_length=100),
    specific_issue: str | None = Query(default=None, max_length=100),
    status: str | None = Query(default=None, max_length=30),
    priority: str | None = Query(default=None, max_length=20),
    team: str | None = Query(default=None, max_length=30),
    engineer: str | None = Query(default=None, max_length=64),
    u: dict = Depends(require_perm("analytics.view")),
) -> dict[str, Any]:
    def _s(v: str | None) -> str | None:
        v = (v or "").strip()
        return v or None

    def _d(v: str | None, label: str):
        if not v:
            return None
        try:
            return datetime.strptime(v, "%Y-%m-%d").date()
        except ValueError:
            raise HTTPException(400, f"{label} must be YYYY-MM-DD")

    f = {
        "date_from": _s(date_from), "date_to": _s(date_to), "main_category": _s(main_category),
        "subcategory": _s(subcategory), "specific_issue": _s(specific_issue), "status": _s(status),
        "priority": _s(priority), "team": _s(team), "engineer": _s(engineer),
    }
    echo = {k: v for k, v in f.items() if v}
    d_from, d_to = _d(f["date_from"], "date_from"), _d(f["date_to"], "date_to")
    if d_from and d_to and d_from > d_to:
        raise HTTPException(400, "date_from must be before date_to")
    if f["status"] and f["status"] not in ALL_TICKET_STATUSES:
        raise HTTPException(400, "Invalid status")
    if f["priority"] and f["priority"] not in PRIORITIES:
        raise HTTPException(400, "Invalid priority")
    if f["team"] and (f["team"] not in TEAMS or f["team"] not in u["_scope"]["assign_teams"]):
        raise HTTPException(403, "That team is outside your administrative scope.")

    # Closure classification if the ticket is closed, otherwise the ticket's own category
    MAIN = "COALESCE(NULLIF(t.closure_main_category,''), NULLIF(split_part(t.issue_type,'/',1),''), 'Unspecified')"
    SUB = "COALESCE(NULLIF(t.closure_subcategory,''), NULLIF(t.subcategory,''), NULLIF(t.category,''), 'Unspecified')"
    ISSUE = "COALESCE(NULLIF(t.closure_issue_type,''), NULLIF(t.subcategory,''), NULLIF(t.category,''), 'Unspecified')"

    where = ["(t.assigned_team IS NULL OR t.assigned_team = ANY(%s))"]
    params: list[Any] = [u["_scope"]["assign_teams"]]
    if d_from:
        where.append("t.created_at >= %s::date"); params.append(d_from)
    if d_to:
        where.append("t.created_at < (%s::date + 1)"); params.append(d_to)
    if f["main_category"]:
        where.append(f"LOWER({MAIN}) = LOWER(%s)"); params.append(f["main_category"])
    if f["subcategory"]:
        where.append(f"LOWER({SUB}) = LOWER(%s)"); params.append(f["subcategory"])
    if f["specific_issue"]:
        where.append(f"LOWER({ISSUE}) = LOWER(%s)"); params.append(f["specific_issue"])
    if f["status"]:
        where.append("t.status = %s"); params.append(f["status"])
    if f["priority"]:
        where.append("t.priority = %s"); params.append(f["priority"])
    if f["team"]:
        where.append("t.assigned_team = %s"); params.append(f["team"])
    if f["engineer"]:
        where.append("UPPER(t.assigned_to) = UPPER(%s)"); params.append(f["engineer"])
    W = " WHERE " + " AND ".join(where)

    with db() as cur:
        policy = _get_sla_policy(cur)
        pending = list(policy.get("pending_statuses") or ACTIVE_STATUSES)
        threshold = int(policy.get("pending_threshold_hours", DEFAULT_PENDING_THRESHOLD_HOURS))

        cur.execute(
            "SELECT COUNT(*) AS total, "
            "COUNT(*) FILTER (WHERE t.status NOT IN ('Resolved','Closed')) AS open, "
            "COUNT(*) FILTER (WHERE t.status IN ('Resolved','Closed')) AS closed, "
            "COUNT(*) FILTER (WHERE t.status = ANY(%s) AND t.created_at < NOW() - make_interval(hours => %s)) AS overdue "
            "FROM hd_tickets t" + W,
            tuple([pending, threshold] + params),
        )
        r = cur.fetchone()
        totals = {k: int(r[k]) for k in ("total", "open", "closed", "overdue")}

        def group(expr: str, extra: str = "") -> list[dict[str, Any]]:
            cur.execute(
                f"SELECT {expr} AS name, COUNT(*) AS count FROM hd_tickets t{W}{extra} GROUP BY 1 ORDER BY 2 DESC, 1",
                tuple(params),
            )
            return [{"name": x["name"], "count": int(x["count"])} for x in cur.fetchall()]

        by_status = group("t.status")
        by_priority = group("t.priority")
        by_team = group("COALESCE(t.assigned_team, 'Unrouted')")
        by_main = group(MAIN)
        by_issue = group(ISSUE)

        cur.execute(
            "SELECT COALESCE(e.full_name, t.assigned_to) AS name, COUNT(*) AS count "
            "FROM hd_tickets t LEFT JOIN hd_users e ON e.employee_code = t.assigned_to"
            + W + " AND t.assigned_to IS NOT NULL GROUP BY 1 ORDER BY 2 DESC, 1",
            tuple(params),
        )
        by_engineer = [{"name": x["name"], "count": int(x["count"])} for x in cur.fetchall()]

        # ---- Trend: daily ----
        cur.execute(
            "SELECT t.created_at::date AS k, COUNT(*) AS n FROM hd_tickets t" + W + " GROUP BY 1", tuple(params))
        created_d = {str(x["k"]): int(x["n"]) for x in cur.fetchall()}
        cur.execute(
            "SELECT COALESCE(t.closed_at, t.resolved_at)::date AS k, COUNT(*) AS n FROM hd_tickets t"
            + W + " AND COALESCE(t.closed_at, t.resolved_at) IS NOT NULL GROUP BY 1", tuple(params))
        closed_d = {str(x["k"]): int(x["n"]) for x in cur.fetchall()}
        cur.execute(
            "SELECT g::date AS d FROM generate_series("
            "GREATEST(COALESCE(%s::date, CURRENT_DATE - 29), COALESCE(%s::date, CURRENT_DATE) - 365), "
            "COALESCE(%s::date, CURRENT_DATE), interval '1 day') g",
            (d_from, d_to, d_to),
        )
        daily = [
            {"date": str(x["d"]), "created": created_d.get(str(x["d"]), 0), "closed": closed_d.get(str(x["d"]), 0)}
            for x in cur.fetchall()
        ]

        # ---- Trend: monthly ----
        cur.execute(
            "SELECT to_char(t.created_at, 'YYYY-MM') AS k, COUNT(*) AS n FROM hd_tickets t" + W + " GROUP BY 1",
            tuple(params))
        created_m = {x["k"]: int(x["n"]) for x in cur.fetchall()}
        cur.execute(
            "SELECT to_char(COALESCE(t.closed_at, t.resolved_at), 'YYYY-MM') AS k, COUNT(*) AS n FROM hd_tickets t"
            + W + " AND COALESCE(t.closed_at, t.resolved_at) IS NOT NULL GROUP BY 1", tuple(params))
        closed_m = {x["k"]: int(x["n"]) for x in cur.fetchall()}
        cur.execute(
            "SELECT to_char(g, 'YYYY-MM') AS m FROM generate_series("
            "GREATEST(date_trunc('month', COALESCE(%s::date, (CURRENT_DATE - interval '11 months')::date)), "
            "date_trunc('month', COALESCE(%s::date, CURRENT_DATE)) - interval '36 months'), "
            "date_trunc('month', COALESCE(%s::date, CURRENT_DATE)), interval '1 month') g",
            (d_from, d_to, d_to),
        )
        monthly = [
            {"month": x["m"], "created": created_m.get(x["m"], 0), "closed": closed_m.get(x["m"], 0)}
            for x in cur.fetchall()
        ]

    return {
        "filters": echo,
        "totals": totals,
        "by_status": by_status,
        "by_main_category": by_main,
        "by_issue": by_issue,
        "by_priority": by_priority,
        "by_team": by_team,
        "by_engineer": by_engineer,
        "trend": {"daily": daily, "monthly": monthly},
    }

@app.get("/api/v2/dashboard/summary")
def dashboard_summary(u: dict = Depends(require_perm("analytics.view"))) -> dict[str, Any]:
    with db() as cur:
        policy = _get_sla_policy(cur)
        threshold_hours = int(policy.get("pending_threshold_hours", DEFAULT_PENDING_THRESHOLD_HOURS))
        pending = list(policy.get("pending_statuses") or ACTIVE_STATUSES)
        if u["role"] == "admin":
            scope_sql, scope_params = " AND (t.assigned_team IS NULL OR t.assigned_team = ANY(%s))", [u["_scope"]["assign_teams"]]
        else:
            if u.get("team") == "Inventory":
                scope_sql, scope_params = " AND (t.assigned_team = 'Inventory' OR t.assigned_to = %s)", [u["employee_code"]]
            else:
                scope_sql, scope_params = " AND ((t.assigned_team = %s) OR t.assigned_to = %s)", [u.get("team"), u["employee_code"]]

        cur.execute(
            "SELECT status, COUNT(*) AS n FROM hd_tickets t WHERE 1=1" + scope_sql + " GROUP BY status",
            tuple(scope_params),
        )
        by_status = {r["status"]: int(r["n"]) for r in cur.fetchall()}

        cur.execute(
            "SELECT COUNT(*) AS n FROM hd_tickets t WHERE t.status = ANY(%s) "
            "AND t.created_at < NOW() - make_interval(hours => %s)" + scope_sql,
            tuple([pending, threshold_hours] + scope_params),
        )
        overdue = int(cur.fetchone()["n"])

    return {
        "by_status": by_status,
        "overdue_count": overdue,
        "pending_threshold_hours": threshold_hours,
    }

# ---------------------------------------------------------------------------
# Chatbot
# ---------------------------------------------------------------------------
_CHAT_RULES: list[tuple[tuple[str, ...], str, str]] = [
    (("slow internet", "network slow", "downtime", "network down"), "Network/NOC", "Network Slow/Downtime"),
    (("wifi", "wi-fi", "wireless"), "Network/NOC", "Wi-Fi"),
    (("vpn",), "Network/NOC", "VPN"),
    (("ethernet", "lan cable", "network port"), "Network/NOC", "LAN/Ethernet"),
    (("internet", "no connection", "cannot connect"), "Network/NOC", "Internet Connectivity"),
    (("ip phone", "voip"), "Network/NOC", "VoIP/IP Phone"),
    (("cctv", "camera"), "Network/NOC", "CCTV/Camera"),
    (("dns", "dhcp"), "Network/NOC", "DNS/DHCP"),
    (("phish", "virus", "malware", "antivirus", "ransomware"), "Software", "Antivirus/Security Software"),
    (("password", "locked", "login", "log in", "access denied", "unlock"), "Software", "Login/Access Issue"),
    (("outlook", "office", "excel", "word", "powerpoint", "teams"), "Software", "Microsoft Office"),
    (("install", "installation"), "Software", "Application Installation"),
    (("windows", "operating system", "boot", "blue screen", "bsod"), "Software", "Operating System"),
    (("keyboard", "mouse", "touchpad"), "Hardware", "Keyboard/Mouse"),
    (("monitor", "screen", "display"), "Hardware", "Monitor/Display"),
    (("charger", "battery", "adapter"), "Hardware", "Battery/Charger"),
    (("printer", "printing", "scanner"), "Hardware", "Printer"),
    (("usb", "pendrive", "pen drive", "peripheral"), "Hardware", "USB/Peripheral"),
    (("laptop", "desktop", "computer", "pc", "hang", "freez", "not turning on", "overheat"),
     "Hardware", "Laptop/Desktop Hardware Issue"),
    (("software", "application", "app", "crash", "not working"), "Software", "Application Not Working"),
]
_CHAT_ASSET_WORDS = {
    "laptop": "Laptop", "charger": "Charger", "phone": "Phone", "keyboard": "Keyboard",
    "mouse": "Mouse", "pendrive": "Pendrive", "pen drive": "Pendrive",
}
_CHAT_PROBLEM_RE = re.compile(r"not working|broken|issue|problem|fault|slow|hang|crash|dead|error|damaged", re.I)
_CHAT_REQUEST_RE = re.compile(r"\b(new|replacement|request|requesting|need a|require)\b", re.I)
_CHAT_CONFIRM_RE = re.compile(
    r"^\s*(yes|yep|yeah|ok|okay|sure|confirm|create( a| the)? ticket|raise( a| the)? ticket|please create( a)? ticket)\W*$",
    re.I,
)
_CHAT_TIPS = {
    "Wi-Fi": "Turn Wi-Fi off and on, forget and rejoin the network, then restart your device.",
    "VPN": "Disconnect and reconnect the VPN, check your internet works without it, then restart the VPN client.",
    "Internet Connectivity": "Check the cable or Wi-Fi, restart your device, and see if others nearby have the same problem.",
    "Login/Access Issue": "Wait 15 minutes if you have been locked out, then try again. Check Caps Lock and the password you are typing.",
    "Microsoft Office": "Close all Office apps, reopen them, and check whether you are signed in.",
    "Battery/Charger": "Try a different power socket and check the charger cable for damage.",
    "Keyboard/Mouse": "Unplug and replug it, or change the batteries if it is wireless.",
    "Monitor/Display": "Check the display cable at both ends and try another port if you have one.",
    "Printer": "Check that the printer is on and connected, clear any stuck jobs, and restart it.",
    "Laptop/Desktop Hardware Issue": "Save your work, shut down fully, wait 30 seconds, and start again.",
}


def _detect_chat_intent(text: str) -> dict[str, str] | None:
    t = (text or "").lower()
    if not t.strip():
        return None
    for word, asset in _CHAT_ASSET_WORDS.items():
        if re.search(r"\b" + re.escape(word), t) and _CHAT_REQUEST_RE.search(t) and not _CHAT_PROBLEM_RE.search(t):
            return {
                "ticket_type": "NEW_ASSET_REQUEST", "issue_type": "INVENTORY",
                "category": "INVENTORY", "subcategory": asset, "requested_asset": asset,
            }
    for keywords, category, sub in _CHAT_RULES:
        if any(re.search(r"\b" + re.escape(k), t) for k in keywords):
            return {"ticket_type": "INCIDENT", "issue_type": category, "category": category, "subcategory": sub}
    return None


def _apply_chat_overrides(draft: dict[str, Any], body: UnifiedChatbotMessageRequest) -> None:
    for k in ("issue_type", "category", "subcategory", "subject", "description", "asset_code", "requested_asset", "reason"):
        v = getattr(body, k, None)
        if isinstance(v, str) and v.strip():
            draft[k] = v.strip()
    if body.work_location is not None:
        draft["work_location"] = body.work_location.model_dump()


def _call_ai(history: list[dict[str, str]], draft: dict[str, Any]) -> str | None:
    if not AI_API_KEY:
        return None
    system = (
        f"You are {AI_ASSISTANT_NAME}, an IT helpdesk assistant for Innovatiview. "
        "Give short, safe, practical troubleshooting steps (max 5 lines). Never ask for passwords. "
        "If the problem may need an engineer, tell the user they can reply 'create ticket'. "
        + (f"Detected category: {draft.get('category')} / {draft.get('subcategory')}." if draft.get("category") else "")
    )
    payload = {
        "model": AI_MODEL,
        "messages": [{"role": "system", "content": system}] + history[-12:],
        "temperature": 0.3,
        "max_tokens": 350,
    }
    req = urllib.request.Request(
        f"{AI_BASE_URL}/chat/completions",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "Authorization": f"Bearer {AI_API_KEY}"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=AI_TIMEOUT_SECONDS) as r:
            data = json.loads(r.read().decode("utf-8"))
        return (data["choices"][0]["message"]["content"] or "").strip() or None
    except Exception as exc:  # noqa: BLE001
        print(f"[chatbot] AI call failed: {type(exc).__name__}: {str(exc)[:200]}")
        return None


def _fallback_reply(draft: dict[str, Any]) -> str:
    if draft.get("ticket_type") == "NEW_ASSET_REQUEST":
        return (
            f"I can raise a request for a new {draft.get('requested_asset')}. "
            "Please tell me why you need it (at least 10 characters), then reply 'create ticket'."
        )
    if draft.get("category"):
        tip = _CHAT_TIPS.get(draft.get("subcategory", ""), "Please restart your device and try again.")
        return f"This looks like a {draft['category']} / {draft['subcategory']} issue. Quick fix to try: {tip}"
    return "Could you tell me a bit more? For example: what is not working, and what error do you see?"


def _draft_to_ticket(d: dict[str, Any]) -> TicketCreate:
    try:
        return TicketCreate(
            ticket_type=d.get("ticket_type") or "INCIDENT",
            issue_type=d.get("issue_type") or "Other",
            category=d.get("category") or "",
            subcategory=d.get("subcategory") or "",
            subject=d.get("subject") or "",
            description=d.get("description") or "",
            asset_code=d.get("asset_code"),
            work_location=d.get("work_location"),
            requested_asset=d.get("requested_asset"),
            reason=d.get("reason") or "",
        )
    except ValidationError as exc:
        msg = str(exc.errors()[0].get("msg", "Invalid ticket details")).replace("Value error, ", "")
        raise HTTPException(422, msg) from exc


def _chat_response(cid: str, reply: str, draft: dict[str, Any], status: str,
                   ticket: dict | None = None) -> dict[str, Any]:
    ready = bool(draft.get("category")) and status == "active"
    return {
        "ok": True,
        "conversation_id": cid,
        "session_id": cid,
        "reply": reply,
        "message": reply,
        "response": reply,
        "assistant": AI_ASSISTANT_NAME,
        "status": status,
        "draft_ticket": draft,
        "can_create_ticket": ready,
        "suggest_ticket": ready,
        "ticket": ticket,
        "ticket_id": ticket["id"] if ticket else None,
    }


@app.post("/api/v2/chatbot/message")
def chatbot_message(
    body: UnifiedChatbotMessageRequest, bg: BackgroundTasks, u: dict = Depends(require_perm("chatbot.use"))
) -> dict[str, Any]:
    text = body.message or ""

    # ---- Phase 1: load/create conversation, store the user message ----
    with db() as cur:
        conv = None
        if body.conversation_id:
            cur.execute(
                "SELECT * FROM hd_chat_conversations WHERE id = %s AND employee_code = %s",
                (body.conversation_id, u["employee_code"]),
            )
            conv = cur.fetchone()
        if not conv or conv["status"] != "active":
            cur.execute(
                "INSERT INTO hd_chat_conversations (id, employee_code) VALUES (%s, %s) RETURNING *",
                (f"CHAT-{secrets.token_hex(8).upper()}", u["employee_code"]),
            )
            conv = cur.fetchone()
        cid = conv["id"]
        draft: dict[str, Any] = dict(conv["draft_ticket"] or {})
        wants_confirm = body.confirm_ticket or (bool(draft.get("category")) and bool(_CHAT_CONFIRM_RE.match(text)))

        if text:
            cur.execute(
                "INSERT INTO hd_chat_messages (conversation_id, sender, content) VALUES (%s, 'user', %s)",
                (cid, text[:2000]),
            )
        cur.execute("SELECT sender, content FROM hd_chat_messages WHERE conversation_id = %s ORDER BY id ASC", (cid,))
        msgs = cur.fetchall()

        user_texts = [m["content"] for m in msgs if m["sender"] == "user" and not _CHAT_CONFIRM_RE.match(m["content"])]

        # Update draft from what the user said (skip when the message is only "yes / create ticket")
        if text and not _CHAT_CONFIRM_RE.match(text):
            intent = _detect_chat_intent(text) or (None if draft.get("category") else _detect_chat_intent(" ".join(user_texts)))
            if intent:
                draft.update(intent)
        if user_texts:
            joined = " ".join(user_texts)[:2000]
            draft.setdefault("subject", user_texts[0][:120])
            draft["description"] = joined
            if draft.get("ticket_type") == "NEW_ASSET_REQUEST":
                draft["reason"] = joined[:1000]
        _apply_chat_overrides(draft, body)

        # ---- Ticket creation path ----
        if wants_confirm:
            _need(u, "tickets.create")
            if not (draft.get("description") or "").strip():
                raise HTTPException(400, "Please describe your issue first, then confirm the ticket.")
            if not draft.get("category"):
                draft.update(ticket_type="INCIDENT", issue_type="Other", category="Other", subcategory="Other")
            policy = _get_sla_policy(cur)
            row, team = _create_ticket_internal(cur, _draft_to_ticket(draft), u, policy)
            inv_emails = _inventory_team_emails(cur) if team == "Inventory" else []
            reply = f"Done. I have created ticket {row['id']} and routed it to the {team} team. You can track it under My Tickets."
            cur.execute(
                "INSERT INTO hd_chat_messages (conversation_id, sender, content, metadata) VALUES (%s, 'assistant', %s, %s)",
                (cid, reply, Json({"ticket_id": row["id"]})),
            )
            cur.execute(
                "UPDATE hd_chat_conversations SET status='ticket_created', created_ticket_id=%s, draft_ticket=%s, "
                "detected_issue_type=%s, detected_category=%s, detected_subcategory=%s, updated_at=NOW() WHERE id=%s",
                (row["id"], Json(draft, dumps=lambda o: json.dumps(o, default=str)),
                 draft.get("issue_type", ""), draft.get("category", ""), draft.get("subcategory", ""), cid),
            )
            ticket_data = ticket_out(row, u, policy)
            _queue_ticket_creation_emails(bg, row, u, inv_emails)
            return _chat_response(cid, reply, draft, "ticket_created", ticket_data)

        history = [
            {"role": "user" if m["sender"] == "user" else "assistant", "content": m["content"]} for m in msgs
        ]

    # ---- Phase 2: AI call outside the DB connection ----
    reply = _call_ai(history, draft) or _fallback_reply(draft)
    if draft.get("category") and draft.get("ticket_type") != "NEW_ASSET_REQUEST":
        reply += "\n\nIf this does not fix it, reply 'create ticket' and I will raise it for you."

    # ---- Phase 3: save reply and draft ----
    with db() as cur:
        cur.execute(
            "INSERT INTO hd_chat_messages (conversation_id, sender, content, metadata) VALUES (%s, 'assistant', %s, %s)",
            (cid, reply, Json({"draft": draft}, dumps=lambda o: json.dumps(o, default=str))),
        )
        cur.execute(
            "UPDATE hd_chat_conversations SET draft_ticket=%s, detected_issue_type=%s, detected_category=%s, "
            "detected_subcategory=%s, updated_at=NOW() WHERE id=%s",
            (Json(draft, dumps=lambda o: json.dumps(o, default=str)),
             draft.get("issue_type", ""), draft.get("category", ""), draft.get("subcategory", ""), cid),
        )
    return _chat_response(cid, reply, draft, "active")
# ---------------------------------------------------------------------------
# Startup
# ---------------------------------------------------------------------------
@app.on_event("startup")
def _startup() -> None:
    init_db()