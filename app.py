"""mimamori (見守り): watches the SMART health of the drives on all your hosts.

This is the server: web page, history, alerts and the agent API.

    gunicorn "app:create_app()"   run the server (unprivileged)
    python app.py health           container health check

The agents (agent.py, their own small image) report to it. Their messages are encrypted and
signed end to end; the server keeps only each agent's public key. The protocol lives in agent.py.

The web page speaks plain HTTP and expects a reverse proxy in front that provides HTTPS.
Plain HTTP without a proxy needs UNSAFE_HTTP and is warned about in the log and on every page.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import hmac
import html
import http.client
import ipaddress
import json
import logging
import os
import queue
import re
import secrets
import smtplib
import socket
import sqlite3
import ssl
import struct
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict, deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from functools import cmp_to_key
from pathlib import Path
from typing import Any, Callable, Iterable, Sequence
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

import agent as protocol

# Everything goes to stdout so it shows up in `docker logs` / Portainer
logging.basicConfig(stream=sys.stdout, level=os.environ.get("LOG_LEVEL", "INFO").upper(),
                    format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("mimamori")

VERSION = os.environ.get("APP_VERSION", "dev")
BASE_DIR = Path(__file__).resolve().parent
DAY = 86400
HEARTBEAT_SECONDS = 60
MIN_REPORT_SECONDS = 20       # per agent
NOTIFY_LIMIT_PER_HOUR = 20    # notifications per agent; more are recorded but not sent
EXAMPLE_PASSWORD = "a-long-secure-password"  # the value in secrets.env.example
MIN_PASSWORD_LENGTH = 12


def env(name: str, default: str = "") -> str:
    return os.environ.get(name, default).strip()


def env_flag(name: str, default: bool = False) -> bool:
    value = env(name).lower()
    return default if not value else value in ("1", "true", "yes", "on")


def env_int(name: str, default: int, lo: int, hi: int) -> int:
    raw = env(name)
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        raise SystemExit(f"{name} must be a whole number") from None
    if not lo <= value <= hi:
        raise SystemExit(f"{name} must be between {lo} and {hi}")
    return value


# ============================================================================
# Configuration (server)
# ============================================================================

@dataclass
class Config:
    admin_user: str
    admin_password: str = field(repr=False)
    data_dir: Path = Path("/data")
    public_url: str = ""
    timezone: str = "UTC"
    retention_days: int = 400
    session_hours: int = 12
    discord_webhook_url: str = field(default="", repr=False)
    webhook_url: str = field(default="", repr=False)
    webhook_secret: str = field(default="", repr=False)
    smtp_host: str = ""
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = field(default="", repr=False)
    smtp_security: str = "starttls"
    mail_from: str = ""
    mail_to: list[str] = field(default_factory=list)
    behind_proxy: bool = True
    # Unsafe options, off unless switched on explicitly. Each one is announced in the log at
    # every start and on the page itself, so that nobody runs with it by accident.
    unsafe_http: bool = False
    unsafe_hide_warnings: bool = False
    unsafe_http_webhooks: bool = False
    unsafe_smtp_plaintext: bool = False


def load_config() -> Config:
    missing = [n for n in ("ADMIN_USER", "ADMIN_PASSWORD") if not env(n)]
    if missing:
        log.critical("%s missing in secrets.env. Set it, then start the container again.",
                     ", ".join(missing))
        raise SystemExit(1)
    # The values in secrets.env.example are public: never run with them
    password = os.environ.pop("ADMIN_PASSWORD")
    if password == EXAMPLE_PASSWORD:
        log.critical("ADMIN_PASSWORD still has the value from secrets.env.example. Set your own "
                     "in secrets.env, then start the container again.")
        raise SystemExit(1)
    if len(password) < MIN_PASSWORD_LENGTH:
        log.warning("ADMIN_PASSWORD is shorter than %d characters. Choose a longer one in "
                    "secrets.env and recreate the container.", MIN_PASSWORD_LENGTH)

    security = env("SMTP_SECURITY", "starttls").lower()
    if security not in {"starttls", "ssl", "none"}:
        raise SystemExit("SMTP_SECURITY must be starttls, ssl or none")
    cfg = Config(
        admin_user=env("ADMIN_USER"),
        admin_password=password,
        data_dir=Path(env("DATA_DIR", "/data")),
        public_url=env("PUBLIC_URL").rstrip("/"),
        timezone=env("TZ", "UTC"),
        retention_days=env_int("RETENTION_DAYS", 400, 7, 3650),
        session_hours=env_int("SESSION_HOURS", 12, 1, 720),
        discord_webhook_url=env("DISCORD_WEBHOOK_URL"),
        webhook_url=env("WEBHOOK_URL"),
        webhook_secret=env("WEBHOOK_SECRET"),
        smtp_host=env("SMTP_HOST"),
        smtp_port=env_int("SMTP_PORT", 465 if security == "ssl" else 587, 1, 65535),
        smtp_user=env("SMTP_USER"),
        smtp_password=env("SMTP_PASSWORD"),
        smtp_security=security,
        mail_from=env("MAIL_FROM"),
        mail_to=[m.strip() for m in env("MAIL_TO").split(",") if m.strip()],
        behind_proxy=env_flag("BEHIND_PROXY", default=True),
        unsafe_http=env_flag("UNSAFE_HTTP"),
        unsafe_hide_warnings=env_flag("UNSAFE_HIDE_WARNINGS"),
        unsafe_http_webhooks=env_flag("UNSAFE_HTTP_WEBHOOKS"),
        unsafe_smtp_plaintext=env_flag("UNSAFE_SMTP_PLAINTEXT"),
    )
    if security == "none" and not cfg.unsafe_smtp_plaintext:
        raise SystemExit("SMTP_SECURITY=none needs UNSAFE_SMTP_PLAINTEXT=true")
    for name in ("DISCORD_WEBHOOK_URL", "WEBHOOK_URL"):
        url = env(name)
        if url and not url.startswith("https://") and not (
                url.startswith("http://") and cfg.unsafe_http_webhooks):
            raise SystemExit(f"{name} must start with https:// (or set UNSAFE_HTTP_WEBHOOKS)")
    if cfg.webhook_secret == "paste-random-key-here":
        log.critical("WEBHOOK_SECRET still has the value from secrets.env.example. Generate one "
                     "with: openssl rand -hex 32")
        raise SystemExit(1)
    if cfg.smtp_host and not (cfg.mail_from and cfg.mail_to):
        raise SystemExit("SMTP_HOST needs MAIL_FROM and MAIL_TO")
    return cfg


def log_unsafe(cfg: Config) -> None:
    if cfg.unsafe_http:
        log.warning("UNSAFE: UNSAFE_HTTP is on. Over plain HTTP, your password, the session and "
                    "all drive data travel unencrypted and can be read by anyone on the network.")
    if cfg.unsafe_http_webhooks:
        log.warning("UNSAFE: UNSAFE_HTTP_WEBHOOKS is on. Notifications to http:// addresses "
                    "travel unencrypted.")
    if cfg.unsafe_smtp_plaintext:
        log.warning("UNSAFE: UNSAFE_SMTP_PLAINTEXT is on. Mail, and the SMTP password, may "
                    "travel unencrypted.")
    if cfg.unsafe_hide_warnings and (cfg.unsafe_http or cfg.unsafe_http_webhooks
                                     or cfg.unsafe_smtp_plaintext):
        log.warning("UNSAFE: UNSAFE_HIDE_WARNINGS is on. The page no longer tells its users about "
                    "the unsafe options above. This log is the only place that still does.")
    if not cfg.behind_proxy:
        log.warning("BEHIND_PROXY is off: the login lockout counts the address of each "
                    "connection. Do not put a proxy in front, or all users share one address.")


# ============================================================================
# SMART data: turn `smartctl --json` output into a small, normalized record.
# The input comes from agents over the network, so it is treated as hostile:
# every field is type-checked, numbers are bounded and strings are truncated.
# ============================================================================

MAX_STR = 128
MAX_ATTRS = 64
MAX_DEVICES = 64
_BIG = 2**63 - 1
_SAFE_TEXT = re.compile(r"[^\x20-\x7e]")
DEVICE_PATH = re.compile(r"^/dev/[A-Za-z0-9_\-/.]{1,64}$")

ATTR_REALLOCATED, ATTR_PENDING, ATTR_UNCORRECTABLE, ATTR_CRC = 5, 197, 198, 199
# Normalized value counts down from 100 as the SSD wears (vendor specific).
WEAR_ATTRS = (177, 231, 233, 202, 169)
NVME_FIELDS = (
    "critical_warning", "temperature", "available_spare", "available_spare_threshold",
    "percentage_used", "data_units_read", "data_units_written", "power_cycles",
    "power_on_hours", "unsafe_shutdowns", "media_errors", "num_err_log_entries",
)


def clean_text(value: Any, limit: int = MAX_STR) -> str:
    if not isinstance(value, str):
        return ""
    return _SAFE_TEXT.sub("", value).strip()[:limit]


def _num(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if -_BIG <= value <= _BIG else None
    if isinstance(value, float) and value == value:  # not NaN
        return int(max(-_BIG, min(_BIG, value)))
    return None


def _get(data: Any, *path: str) -> Any:
    for key in path:
        if not isinstance(data, dict):
            return None
        data = data.get(key)
    return data


def _messages(raw: dict) -> list:
    messages = _get(raw, "smartctl", "messages")
    return messages if isinstance(messages, list) else []


def parse_smart(raw: Any, device_hint: str = "") -> dict | None:
    """Parse one device's smartctl JSON. Returns None if nothing usable is in it."""
    if not isinstance(raw, dict):
        return None
    device = clean_text(_get(raw, "device", "name")) or clean_text(device_hint)
    if not DEVICE_PATH.match(device):
        device = ""
    protocol = clean_text(_get(raw, "device", "protocol")).lower()
    serial = clean_text(_get(raw, "serial_number"), 64)
    model = clean_text(_get(raw, "model_name")) or " ".join(
        p for p in (clean_text(_get(raw, "scsi_vendor")), clean_text(_get(raw, "scsi_product"))) if p)
    out: dict[str, Any] = {
        "device": device, "serial": serial, "model": model,
        "firmware": clean_text(_get(raw, "firmware_version"), 32),
        "capacity": _num(_get(raw, "user_capacity", "bytes")),
        "rpm": None, "kind": "unknown", "smart_passed": None,
        "temp": _num(_get(raw, "temperature", "current")),
        "power_on_hours": _num(_get(raw, "power_on_time", "hours")),
        "reallocated": None, "pending": None, "uncorrectable": None, "crc_errors": None,
        "wear": None, "media_errors": None, "critical_warning": None,
        "attrs": [], "standby": False, "error": "",
    }

    if not serial:
        out["standby"] = any("standby" in clean_text(_get(m, "string"), 512).lower()
                             for m in _messages(raw))
        if out["standby"] or not (model and device):
            first_error = next((clean_text(_get(m, "string"), 200) for m in _messages(raw)
                                if _get(m, "severity") == "error"), "")
            out["error"] = "" if out["standby"] else (first_error or "no SMART data")
            return out if device else None
        # Identified but without a serial (USB bridges, virtual disks): key it by its path
        out["serial"] = f"no-serial:{device}"

    passed = _get(raw, "smart_status", "passed")
    if isinstance(passed, bool):
        out["smart_passed"] = passed
    rotation = _num(_get(raw, "rotation_rate"))
    if protocol == "nvme":
        out["kind"] = "nvme"
    elif rotation == 0:
        out["kind"] = "ssd"
    elif rotation and rotation > 0:
        out["kind"] = "hdd"
        out["rpm"] = rotation

    table = _get(raw, "ata_smart_attributes", "table")
    if isinstance(table, list):
        _parse_ata(out, table)
    nvme = _get(raw, "nvme_smart_health_information_log")
    if isinstance(nvme, dict):
        _parse_nvme(out, nvme)
    grown = _num(_get(raw, "scsi_grown_defect_list"))
    if grown is not None and out["reallocated"] is None:
        out["reallocated"] = grown
    for key in ("temp", "power_on_hours", "wear"):
        if out[key] is not None and out[key] < 0:
            out[key] = None
    # Devices without a sensor (virtual disks, many USB bridges) report 0 °C; a running
    # drive is never that cold
    if out["temp"] == 0:
        out["temp"] = None
    return out


def _parse_ata(out: dict, table: list) -> None:
    by_id: dict[int, dict] = {}
    for row in table[:MAX_ATTRS * 4]:
        attr_id = _num(_get(row, "id"))
        if attr_id is None or not 0 < attr_id < 256 or attr_id in by_id:
            continue
        by_id[attr_id] = {
            "id": attr_id, "name": clean_text(_get(row, "name"), 48),
            "value": _num(_get(row, "value")), "worst": _num(_get(row, "worst")),
            "thresh": _num(_get(row, "thresh")), "raw": _num(_get(row, "raw", "value")),
        }
        if len(by_id) >= MAX_ATTRS:
            break
    out["attrs"] = [by_id[k] for k in sorted(by_id)]

    def raw(attr_id: int) -> int | None:
        entry = by_id.get(attr_id)
        return entry["raw"] if entry else None

    out["reallocated"] = raw(ATTR_REALLOCATED)
    out["pending"] = raw(ATTR_PENDING)
    out["uncorrectable"] = raw(ATTR_UNCORRECTABLE)
    out["crc_errors"] = raw(ATTR_CRC)
    if out["kind"] == "ssd":
        for attr_id in WEAR_ATTRS:
            entry = by_id.get(attr_id)
            if entry and entry["value"] is not None and 0 <= entry["value"] <= 100:
                out["wear"] = 100 - entry["value"]
                break


def _parse_nvme(out: dict, nvme_log: dict) -> None:
    out["attrs"] = [{"id": None, "name": name, "value": None, "worst": None, "thresh": None,
                     "raw": _num(nvme_log.get(name))}
                    for name in NVME_FIELDS if _num(nvme_log.get(name)) is not None]
    out["wear"] = _num(nvme_log.get("percentage_used"))
    out["media_errors"] = _num(nvme_log.get("media_errors"))
    out["critical_warning"] = _num(nvme_log.get("critical_warning"))
    if out["temp"] is None:
        out["temp"] = _num(nvme_log.get("temperature"))
    if out["power_on_hours"] is None:
        out["power_on_hours"] = _num(nvme_log.get("power_on_hours"))


# ============================================================================
# Thresholds, drive status and alert transitions.
# A drive's issues are a dict  metric -> {"level": "warn"|"crit", "value": n, "text": ...}.
# Comparing the issues of two checks gives the alerts: new issue, worsened, resolved.
# ============================================================================

GROWTH_CHOICES = ("off", "warn", "crit")
KINDS = ("hdd", "ssd", "nvme", "unknown")
COUNTERS = {
    "reallocated": "reallocated sectors",
    "pending": "pending sectors",
    "uncorrectable": "uncorrectable sectors",
    "media_errors": "media errors",
    "crc_errors": "CRC errors",
}
# Any reallocated, pending or uncorrectable sector warns; growth is critical.
DEFAULT_THRESHOLDS: dict[str, Any] = {
    "temp": {
        "hdd": {"warn": 50, "crit": 55},
        "ssd": {"warn": 60, "crit": 70},
        "nvme": {"warn": 70, "crit": 80},
        "unknown": {"warn": 55, "crit": 65},
    },
    "wear": {"warn": 80, "crit": 95},
    "reallocated": {"warn": 1, "crit": None, "growth": "crit"},
    "pending": {"warn": 1, "crit": None, "growth": "crit"},
    "uncorrectable": {"warn": 1, "crit": None, "growth": "crit"},
    "media_errors": {"warn": 1, "crit": None, "growth": "crit"},
    # CRC errors are usually the cable, not the drive, and old ones never reset
    "crc_errors": {"warn": None, "crit": None, "growth": "warn"},
}
SAMPLE_FIELDS = ("temp", "power_on_hours", "smart_passed", "reallocated", "pending",
                 "uncorrectable", "crc_errors", "wear", "media_errors", "critical_warning")


def merge_thresholds(global_: dict | None, overrides: dict | None) -> dict:
    """Defaults <- global settings <- per-drive overrides."""
    out = json.loads(json.dumps(DEFAULT_THRESHOLDS))
    for layer in (global_ or {}, overrides or {}):
        for metric, conf in layer.items():
            if metric not in out or not isinstance(conf, dict):
                continue
            if metric == "temp":
                for kind, pair in conf.items():
                    if kind in out["temp"] and isinstance(pair, dict):
                        out["temp"][kind].update(_clean_pair(pair))
            else:
                out[metric].update(_clean_pair(conf))
    return out


def _clean_pair(conf: dict) -> dict:
    clean: dict[str, Any] = {}
    for key in ("warn", "crit"):
        if key in conf:
            v = conf[key]
            ok = v is None or (isinstance(v, int) and not isinstance(v, bool) and 0 <= v <= 10**12)
            clean[key] = v if ok else None
    if conf.get("growth") in GROWTH_CHOICES:
        clean["growth"] = conf["growth"]
    return clean


def _level(value: int | None, warn: int | None, crit: int | None) -> str | None:
    if value is None:
        return None
    if crit is not None and value >= crit:
        return "crit"
    if warn is not None and value >= warn:
        return "warn"
    return None


def _max_level(a: str | None, b: str | None) -> str | None:
    order = {None: 0, "warn": 1, "crit": 2}
    return a if order[a] >= order[b] else b


def find_issues(sample: dict, baseline: dict | None, kind: str, thresholds: dict,
                temp: bool = True) -> dict:
    """Issues for the newest sample. Growth is measured against `baseline`.
    temp=False leaves the temperature out (a drive whose sensor is marked as faulty)."""
    issues: dict[str, dict] = {}
    cw = sample.get("critical_warning")
    # For NVMe, smartctl reports FAILED whenever a critical warning flag is set; the flags
    # then explain it better than a second "FAILED" issue
    if sample.get("smart_passed") in (False, 0) and not cw:
        issues["smart"] = {"level": "crit", "value": 0, "text": "SMART overall health check FAILED"}
    if cw:
        issue = _critical_warning_issue(cw, temp)
        if issue:
            issues["critical_warning"] = issue
    temp = sample.get("temp") if temp else None
    t = thresholds["temp"].get(kind) or thresholds["temp"]["unknown"]
    level = _level(temp, t["warn"], t["crit"])
    if level:
        limit = t["crit"] if level == "crit" else t["warn"]
        word = "critical" if level == "crit" else "warn"
        issues["temp"] = {"level": level, "value": temp,
                          "text": f"Temperature {temp} °C ({word} at {limit})"}
    wear = sample.get("wear")
    level = _level(wear, thresholds["wear"]["warn"], thresholds["wear"]["crit"])
    if level:
        issues["wear"] = {"level": level, "value": wear, "text": f"Wear at {wear} %"}
    for metric, label in COUNTERS.items():
        value = sample.get(metric)
        if value is None:
            continue
        conf = thresholds[metric]
        level = _level(value, conf["warn"], conf["crit"])
        prev = baseline.get(metric) if baseline else None
        grew = prev is not None and value > prev
        if grew and conf.get("growth", "off") != "off":
            level = _max_level(level, conf["growth"])
        if level:
            text = f"{value} {label}" + (f" (+{value - prev})" if grew else "")
            issues[metric] = {"level": level, "value": value, "text": text}
    return issues


# NVMe critical warning bits (NVMe spec, SMART / Health log byte 0)
NVME_WARNING_TEMP = 0x02
NVME_WARNING_BITS = (
    (0x01, "spare below threshold"),
    (NVME_WARNING_TEMP, "temperature out of range"),
    (0x04, "reliability degraded"),
    (0x08, "read-only"),
    (0x10, "volatile memory backup failed"),
    (0x20, "persistent memory read-only"),
)


def _critical_warning_issue(cw: int, temp: bool) -> dict | None:
    """The issue for an NVMe critical warning value. The temperature flag alone only warns
    (it is also set by implausible sensor readings, e.g. some USB bridges) and is left out
    when the drive's sensor is marked as faulty; every other flag is critical."""
    if not temp:
        cw &= ~NVME_WARNING_TEMP
    if not cw:
        return None
    names = [name for bit, name in NVME_WARNING_BITS if cw & bit] or ["unknown flag"]
    level = "warn" if cw == NVME_WARNING_TEMP else "crit"
    return {"level": level, "value": cw,
            "text": f"NVMe critical warning: {', '.join(names)} ({cw})"}


def status_of(issues: dict) -> str:
    levels = {i["level"] for i in issues.values()}
    return "failing" if "crit" in levels else "watch" if "warn" in levels else "healthy"


def summary_of(issues: dict) -> str:
    if not issues:
        return ""
    return sorted(issues.values(), key=lambda i: i["level"] != "crit")[0]["text"]


def transitions(old: dict, new: dict) -> list[dict]:
    """Alerts for the change from `old` issues to `new` issues."""
    out = []
    for metric, issue in new.items():
        before = old.get(metric)
        if before is None:
            out.append({"kind": "new_issue", "level": issue["level"], "metric": metric,
                        "text": issue["text"]})
        elif (issue["level"] == "crit" and before["level"] == "warn") or (
                metric in COUNTERS and issue["value"] > before["value"]) or (
                metric == "temp" and issue["level"] != before["level"]):
            out.append({"kind": "worsened", "level": issue["level"], "metric": metric,
                        "text": issue["text"].split(" (+")[0], "from": before["value"]})
    for metric, issue in old.items():
        if metric not in new:
            out.append({"kind": "resolved", "level": "ok", "metric": metric, "text": issue["text"]})
    return out


# ============================================================================
# Storage: SQLite, one connection per thread. Writes that read-modify-write
# shared rows run under Database.lock.
# ============================================================================

SCHEMA = """
CREATE TABLE IF NOT EXISTS agents (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    location TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL,
    last_message INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_seen INTEGER,
    last_report INTEGER,
    agent_version TEXT NOT NULL DEFAULT '',
    hostname TEXT NOT NULL DEFAULT '',
    scan_requested INTEGER NOT NULL DEFAULT 0,
    offline_alerted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS drives (
    id INTEGER PRIMARY KEY,
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    serial TEXT NOT NULL,
    model TEXT NOT NULL DEFAULT '',
    device TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'unknown',
    capacity INTEGER,
    rpm INTEGER,
    firmware TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'healthy',
    summary TEXT NOT NULL DEFAULT '',
    issues TEXT NOT NULL DEFAULT '{}',
    overrides TEXT NOT NULL DEFAULT '{}',
    muted INTEGER NOT NULL DEFAULT 0,
    standby INTEGER NOT NULL DEFAULT 0,
    UNIQUE (agent_id, serial)
);
CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY,
    drive_id INTEGER NOT NULL REFERENCES drives(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    temp INTEGER, power_on_hours INTEGER, smart_passed INTEGER, reallocated INTEGER,
    pending INTEGER, uncorrectable INTEGER, crc_errors INTEGER, wear INTEGER,
    media_errors INTEGER, critical_warning INTEGER,
    attrs TEXT
);
CREATE INDEX IF NOT EXISTS samples_drive_ts ON samples (drive_id, ts);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY,
    ts INTEGER NOT NULL,
    agent_id TEXT REFERENCES agents(id) ON DELETE CASCADE,
    drive_id INTEGER REFERENCES drives(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    level TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT '',
    channels TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS alerts_ts ON alerts (ts);
CREATE INDEX IF NOT EXISTS alerts_drive ON alerts (drive_id, ts);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
-- Added in 0.2.2. New tables are created in older databases as well, since this script runs
-- at every start; new columns of existing tables go into MIGRATIONS.
CREATE TABLE IF NOT EXISTS hosts (
    agent_id TEXT PRIMARY KEY REFERENCES agents(id) ON DELETE CASCADE,
    os_info TEXT NOT NULL DEFAULT '{}',
    packages TEXT NOT NULL DEFAULT '[]',
    packages_hash TEXT NOT NULL DEFAULT '',
    reported INTEGER NOT NULL,
    updates TEXT NOT NULL DEFAULT '[]',
    unfixed INTEGER NOT NULL DEFAULT 0,
    checked INTEGER,
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS vulns (
    id TEXT PRIMARY KEY,
    modified TEXT NOT NULL,
    data TEXT NOT NULL,
    fetched INTEGER NOT NULL
);
-- Added in 0.3.2: used space of the host's filesystems (agents from 0.3.2 on, when mounted)
CREATE TABLE IF NOT EXISTS filesystems (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    fstype TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    block TEXT NOT NULL DEFAULT '',
    disks TEXT NOT NULL DEFAULT '[]',
    total INTEGER NOT NULL,
    used INTEGER NOT NULL,
    free INTEGER NOT NULL,
    level TEXT NOT NULL DEFAULT '',
    reported INTEGER NOT NULL,
    PRIMARY KEY (agent_id, name)
);
CREATE TABLE IF NOT EXISTS fs_samples (
    agent_id TEXT NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    ts INTEGER NOT NULL,
    used INTEGER NOT NULL,
    total INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fs_samples_name_ts ON fs_samples (agent_id, name, ts);
-- Added in 0.3.2: the status monitor, websites and services the server checks itself
CREATE TABLE IF NOT EXISTS monitors (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    kind TEXT NOT NULL,                       -- http, tcp or ping
    target TEXT NOT NULL,                     -- the URL (http) or host name / address
    port INTEGER,                             -- tcp
    expect TEXT NOT NULL DEFAULT '200-399',   -- http: the status codes that count as up
    check_tls INTEGER NOT NULL DEFAULT 1,     -- verify the certificate (https, tcp)
    tls_warn_days INTEGER NOT NULL DEFAULT 14,
    interval INTEGER NOT NULL DEFAULT 60,     -- seconds between checks
    timeout INTEGER NOT NULL DEFAULT 10,      -- seconds
    failures INTEGER NOT NULL DEFAULT 2,      -- failed checks in a row before it is down
    paused INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0,
    created INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'pending',   -- pending, up or down
    fail_count INTEGER NOT NULL DEFAULT 0,
    last_check INTEGER,
    last_change INTEGER,
    last_ms INTEGER,
    last_code INTEGER,
    last_error TEXT NOT NULL DEFAULT '',
    tls_expires INTEGER,
    tls_level TEXT NOT NULL DEFAULT ''        -- warn while the certificate expires soon
);
CREATE TABLE IF NOT EXISTS monitor_samples (
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    ok INTEGER NOT NULL,
    ms INTEGER
);
CREATE INDEX IF NOT EXISTS monitor_samples_ts ON monitor_samples (monitor_id, ts);
-- Added in 0.3.3: checks older than two days, summed up per hour (see rollup_monitor_samples)
CREATE TABLE IF NOT EXISTS monitor_hours (
    monitor_id INTEGER NOT NULL REFERENCES monitors(id) ON DELETE CASCADE,
    hour INTEGER NOT NULL,                    -- start of the hour (unix time)
    checks INTEGER NOT NULL,
    ok INTEGER NOT NULL,                      -- of them up
    ms_sum INTEGER NOT NULL DEFAULT 0,        -- response times of the checks that were up
    ms_count INTEGER NOT NULL DEFAULT 0,
    ms_max INTEGER,
    PRIMARY KEY (monitor_id, hour)
);
-- Added in 0.3.3: Docker images whose registry is asked for newer versions. You update by
-- hand and confirm it on the page; the agents are not involved.
CREATE TABLE IF NOT EXISTS images (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    image TEXT NOT NULL,                      -- e.g. docker.io/library/nginx (see parse_image)
    version TEXT NOT NULL,                    -- the tag you run, e.g. 1.27.2 or latest
    track TEXT NOT NULL,                      -- stable, major, beta or digest (IMAGE_TRACKS)
    location TEXT NOT NULL DEFAULT '',        -- where it runs, e.g. the compose file (a note)
    created INTEGER NOT NULL,
    digest TEXT NOT NULL DEFAULT '',          -- digest: the image you run (confirmed)
    latest TEXT NOT NULL DEFAULT '',          -- the newest version (or digest) found, '' if none
    newer TEXT NOT NULL DEFAULT '[]',         -- the newer versions found, newest first
    found INTEGER,                            -- when `latest` was first seen
    checked INTEGER,                          -- NULL: check soon
    error TEXT NOT NULL DEFAULT '',
    muted INTEGER NOT NULL DEFAULT 0
);
-- Added in 0.3.3: push checks. A backup (Backrest) or a cron job calls its secret URL when it
-- ran; mimamori alerts when it reports a failure or does not report in time.
CREATE TABLE IF NOT EXISTS heartbeats (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,          -- SHA-256 of the secret in the URL, never the secret
    interval INTEGER NOT NULL DEFAULT 86400,  -- seconds between two runs
    grace INTEGER NOT NULL DEFAULT 7200,      -- seconds a run may be late before it is overdue
    created INTEGER NOT NULL,
    armed INTEGER NOT NULL,                   -- the deadline counts from here (created, resumed)
    status TEXT NOT NULL DEFAULT 'new',       -- new, up, late or failed
    running INTEGER,                          -- start of a run that has not ended yet
    last_ping INTEGER,
    last_success INTEGER,
    last_change INTEGER,
    last_message TEXT NOT NULL DEFAULT '',
    paused INTEGER NOT NULL DEFAULT 0,
    muted INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS heartbeat_pings (
    heartbeat_id INTEGER NOT NULL REFERENCES heartbeats(id) ON DELETE CASCADE,
    ts INTEGER NOT NULL,
    kind TEXT NOT NULL,                       -- success, start, fail or log
    message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS heartbeat_pings_ts ON heartbeat_pings (heartbeat_id, ts);
-- Added in 0.3.5: read-only tokens for the summary API (Home Assistant, scripts), see docs/api.md
CREATE TABLE IF NOT EXISTS api_tokens (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,          -- SHA-256 of the token, never the token itself
    created INTEGER NOT NULL,
    last_used INTEGER
);
"""


# (table, column, definition), applied in order to databases that lack the column.
# New columns go here instead of into SCHEMA, so databases of older versions get them too.
MIGRATIONS: list[tuple[str, str, str]] = [
    ("drives", "firmware_issue", "TEXT NOT NULL DEFAULT '{}'"),
    # 1: the drive's temperature sensor is faulty; readings are kept but not evaluated or shown
    ("drives", "temp_ignored", "INTEGER NOT NULL DEFAULT 0"),
    # Alerts of the status monitor (0.3.2), which belong to no agent
    ("alerts", "monitor_id", "INTEGER REFERENCES monitors(id) ON DELETE CASCADE"),
    # Alerts of the Docker image check (0.3.3)
    ("alerts", "image_id", "INTEGER REFERENCES images(id) ON DELETE CASCADE"),
    # Alerts of the push checks (0.3.3)
    ("alerts", "heartbeat_id", "INTEGER REFERENCES heartbeats(id) ON DELETE CASCADE"),
    # Regular updates from apt's package index (0.3.8), JSON; '' when the agent sends none
    ("hosts", "upgrades", "TEXT NOT NULL DEFAULT ''"),
]


class Database:
    def __init__(self, path: Path):
        self.path = path
        self.lock = threading.RLock()
        self._local = threading.local()
        with self.lock:
            self.conn().executescript(SCHEMA)
            self._migrate()

    def _migrate(self) -> None:
        """Columns added after the first release, so a database from an older version keeps
        working. Only ever add to this list."""
        for table, column, ddl in MIGRATIONS:
            names = {r["name"] for r in self.conn().execute(f"PRAGMA table_info({table})")}
            if column not in names:
                self.conn().execute(f"ALTER TABLE {table} ADD COLUMN {column} {ddl}")

    def conn(self) -> sqlite3.Connection:
        conn = getattr(self._local, "conn", None)
        if conn is None:
            # Autocommit; multi-statement writes use transaction() explicitly
            conn = sqlite3.connect(self.path, timeout=30, isolation_level=None)
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute("PRAGMA busy_timeout=30000")
            self._local.conn = conn
        return conn

    def all(self, sql: str, params: tuple = ()) -> list[sqlite3.Row]:
        return self.conn().execute(sql, params).fetchall()

    def one(self, sql: str, params: tuple = ()) -> sqlite3.Row | None:
        return self.conn().execute(sql, params).fetchone()

    def execute(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self.lock:
            return self.conn().execute(sql, params)

    def transaction(self) -> "_Tx":
        return _Tx(self)

    def get_setting(self, key: str, default: Any = None) -> Any:
        row = self.one("SELECT value FROM settings WHERE key = ?", (key,))
        if row is None:
            return default
        try:
            return json.loads(row["value"])
        except ValueError:
            return default

    def set_setting(self, key: str, value: Any) -> None:
        self.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                     (key, json.dumps(value)))


class _Tx:
    """`with db.transaction() as conn:` holds the write lock and commits at the end."""

    def __init__(self, db: Database):
        self.db = db

    def __enter__(self) -> sqlite3.Connection:
        self.db.lock.acquire()
        self.conn = self.db.conn()
        self.conn.execute("BEGIN IMMEDIATE")
        return self.conn

    def __exit__(self, exc_type, exc, tb) -> None:
        try:
            self.conn.execute("COMMIT" if exc_type is None else "ROLLBACK")
        finally:
            self.db.lock.release()


# ============================================================================
# Notifications: Discord webhook, mail and a custom (HMAC-signed) webhook.
# Sending happens on a background thread so requests never wait on a slow mail
# server. URLs and passwords are never logged: they can contain tokens.
# ============================================================================

NOTIFY_TIMEOUT = 15
COLORS = {"crit": 0xEE6A5F, "warn": 0xE9B949, "ok": 0x4CC38A, "info": 0x98A6BA}
ALERT_LABELS = {
    "new_issue": "New issue", "worsened": "Worsened", "resolved": "Resolved",
    "missing": "Missing", "back": "Back", "agent_offline": "Agent offline",
    "agent_online": "Agent online", "test": "Test", "report": "Weekly report",
    "updates": "Missing updates", "firmware": "Firmware", "storage": "Disk space",
    "monitor_down": "Down", "monitor_up": "Up", "monitor_tls": "Certificate",
    "docker": "Docker image",
    "push_fail": "Failed", "push_late": "Overdue", "push_ok": "Back",
}
CHANNELS = ("Discord", "mail", "webhook")
SEVERITIES = ("low", "middle", "high")
# What each channel is sent, chosen per channel in Settings → Notifications:
# topic -> (label, default). The defaults send everything that was sent before 0.2.2.
# Shown as critical, medium, low. The keys stay high/middle/low: they are part of the webhook
# payload ("severity", "topics") and of saved notification rules.
SEVERITY_NAMES = {"high": "critical", "middle": "medium", "low": "low"}
NOTIFY_TOPICS: dict[str, tuple[str, bool]] = {
    "drive_high": ("Drive issues · critical: Failing or missing", True),
    "drive_middle": ("Drive issues · medium: Watch (sectors, wear)", True),
    "drive_low": ("Drive issues · low: Watch (temperature, cable CRC errors)", True),
    "recovery": ("Recoveries: issue resolved, drive back", True),
    "updates_high": ("Missing updates · critical", True),
    "updates_middle": ("Missing updates · medium", True),
    "updates_low": ("Missing updates · low", False),
    "storage_high": ("Disk space · critical: almost full", True),
    "storage_middle": ("Disk space · medium: filling up", True),
    "monitor_high": ("Status monitor · critical: site or service down", True),
    "monitor_middle": ("Status monitor · medium: certificate expires soon", True),
    "monitor_ok": ("Status monitor: back up, certificate renewed", True),
    # Off by default: the overview shows it, and some images get a new version every week
    "docker": ("Docker images: a new version is available", False),
    "push_high": ("Backups and jobs · critical: failed or overdue", True),
    "push_ok": ("Backups and jobs: ran fine again", True),
    "agent":("Agent offline or back online", True),
    "report": ("Weekly report", True),
}
# Usually the room or the cable, not the drive itself
LOW_METRICS = {"temp", "crc_errors"}


def drive_topic(kind: str, level: str, metric: str = "") -> str:
    if kind in ("resolved", "back"):
        return "recovery"
    if level == "crit":
        return "drive_high"
    return "drive_low" if metric in LOW_METRICS else "drive_middle"


def drive_rank(status: str, issues: dict) -> str | None:
    """A drive's place in the common ranking, like its notifications: Failing or missing is
    high, Watch is middle, or low when only the temperature or cable CRC errors cause it."""
    if status in ("failing", "missing"):
        return "high"
    if status == "watch":
        return "low" if issues and all(m in LOW_METRICS for m in issues) else "middle"
    return None


# The headline follows the worst finding, drives and updates alike
POND = {None: "The pond is calm.", "low": "A light breeze on the pond.",
        "middle": "Ripples on the pond.", "high": "The pond is restless."}


def worst_rank(levels: Iterable[str | None]) -> str | None:
    found = [lvl for lvl in levels if lvl]
    return max(found, key=SEVERITIES.index) if found else None


def topics_severity(topics: Sequence[str] | set[str] | None) -> str:
    """The highest of low/middle/high among the topics, or "" if none has one."""
    found = [t.rsplit("_", 1)[1] for t in topics or () if t.rsplit("_", 1)[-1] in SEVERITIES]
    return max(found, key=SEVERITIES.index, default="")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None  # a redirect could lead to http:// or another host


_opener = urllib.request.build_opener(
    _NoRedirect, urllib.request.HTTPSHandler(context=ssl.create_default_context()))


def _post_json(url: str, body: bytes, headers: dict[str, str]) -> None:
    req = urllib.request.Request(url, data=body, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "mimamori", **headers})
    with _opener.open(req, timeout=NOTIFY_TIMEOUT) as resp:
        if resp.status >= 300:
            raise RuntimeError(f"HTTP {resp.status}")


def make_event(kind: str, level: str, title: str, detail: str, *, fields: dict | None = None,
               footer: str = "mimamori", url: str = "", extra: dict | None = None) -> dict:
    return {"kind": kind, "label": ALERT_LABELS.get(kind, kind), "level": level, "title": title,
            "detail": detail, "fields": fields or {}, "footer": footer, "url": url,
            "ts": int(time.time()), **(extra or {})}


class Notifier:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._queue: queue.Queue = queue.Queue(maxsize=1000)
        threading.Thread(target=self._run, name="notifier", daemon=True).start()

    def channels(self) -> dict[str, bool]:
        return {"Discord": bool(self.cfg.discord_webhook_url), "mail": bool(self.cfg.smtp_host),
                "webhook": bool(self.cfg.webhook_url)}

    def configured(self) -> list[str]:
        return [name for name, on in self.channels().items() if on]

    def send(self, event: dict, on_done: Callable[[list[str]], None] | None = None,
             only: Sequence[str] | None = None) -> None:
        """Sends to every configured channel, or only to those in `only`."""
        targets = [c for c in self.configured() if only is None or c in only]
        if not targets:
            if on_done:
                on_done([])
            return
        try:
            self._queue.put_nowait((event, on_done, targets))
        except queue.Full:
            log.error("Notification queue full, dropping a %s notification", event.get("kind"))

    def _run(self) -> None:
        while True:
            event, on_done, targets = self._queue.get()
            sent = [name for name, fn in (("Discord", self._discord), ("mail", self._mail),
                                          ("webhook", self._webhook))
                    if name in targets and self._retry(name, fn, event)]
            if on_done:
                try:
                    on_done(sent)
                except Exception:  # never let a callback kill the worker
                    log.exception("Notification callback failed")

    def _retry(self, name: str, fn: Callable[[dict], None], event: dict) -> bool:
        for attempt in range(3):
            try:
                fn(event)
                return True
            except (urllib.error.URLError, OSError, smtplib.SMTPException, RuntimeError) as exc:
                reason = getattr(exc, "reason", None) or getattr(exc, "code", None) or type(exc).__name__
                log.warning("Sending to %s failed (attempt %d): %s", name, attempt + 1, reason)
                time.sleep(2 ** attempt * 2)
        return False

    def _discord(self, event: dict) -> None:
        embed = {
            "title": event["title"][:256],
            "description": event["detail"][:4000],
            "color": COLORS.get(event["level"], COLORS["info"]),
            "fields": [{"name": k[:256], "value": str(v)[:1024] or "–", "inline": True}
                       for k, v in event.get("fields", {}).items()][:25],
            "footer": {"text": event.get("footer", "mimamori")[:2048]},
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(event["ts"])),
        }
        if event.get("url"):
            embed["url"] = event["url"]
        # Drive names come from hardware: never let them ping anyone
        body = json.dumps({"username": "Mimamori", "embeds": [embed],
                           "allowed_mentions": {"parse": []}}).encode()
        _post_json(self.cfg.discord_webhook_url, body, {})

    def _webhook(self, event: dict) -> None:
        body = json.dumps({k: v for k, v in event.items() if k != "html"}).encode()
        headers = {}
        if self.cfg.webhook_secret:
            ts = str(int(time.time()))
            sig = hmac.new(self.cfg.webhook_secret.encode(), ts.encode() + b"." + body,
                           hashlib.sha256).hexdigest()
            headers = {"X-Mimamori-Timestamp": ts, "X-Mimamori-Signature": f"sha256={sig}"}
        _post_json(self.cfg.webhook_url, body, headers)

    def _mail(self, event: dict) -> None:
        cfg = self.cfg
        msg = EmailMessage()
        msg["Subject"] = f"[mimamori] {event['title']}"[:200]
        msg["From"] = cfg.mail_from
        msg["To"] = ", ".join(cfg.mail_to)
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="mimamori.local")
        lines = [event["title"], "", event["detail"], ""]
        lines += [f"{k}: {v}" for k, v in event.get("fields", {}).items()]
        if event.get("url"):
            lines += ["", event["url"]]
        msg.set_content("\n".join(lines))
        msg.add_alternative(event.get("html") or _mail_html(event), subtype="html")
        context = ssl.create_default_context()
        if cfg.smtp_security == "ssl":
            server: smtplib.SMTP = smtplib.SMTP_SSL(cfg.smtp_host, cfg.smtp_port,
                                                    timeout=NOTIFY_TIMEOUT, context=context)
        else:
            server = smtplib.SMTP(cfg.smtp_host, cfg.smtp_port, timeout=NOTIFY_TIMEOUT)
        with server:
            if cfg.smtp_security == "starttls":
                server.starttls(context=context)
            if cfg.smtp_user:
                server.login(cfg.smtp_user, cfg.smtp_password)
            server.send_message(msg)


def _mail_html(event: dict) -> str:
    e = html.escape
    color = "#%06X" % COLORS.get(event["level"], COLORS["info"])
    rows = "".join(f'<tr><td style="color:#98A6BA;padding:2px 16px 2px 0">{e(str(k))}</td>'
                   f'<td style="color:#EDF1F6">{e(str(v))}</td></tr>'
                   for k, v in event.get("fields", {}).items())
    link = (f'<p><a style="color:#4CC38A" href="{e(event["url"])}">Open in mimamori</a></p>'
            if event.get("url") else "")
    return ('<div style="background:#0B1220;padding:24px;font-family:sans-serif">'
            f'<div style="background:#131F33;border-left:4px solid {color};border-radius:8px;padding:16px">'
            f'<h2 style="color:#EDF1F6;margin:0 0 8px">{e(event["title"])}</h2>'
            f'<p style="color:#C9D2DE">{e(event["detail"])}</p><table>{rows}</table>{link}</div>'
            f'<p style="color:#98A6BA;font-size:12px">{e(event.get("footer", "mimamori"))}</p></div>')


# ============================================================================
# Missing updates. Host packages are checked against the OSV vulnerability database
# (api.osv.dev, which carries the security trackers of Debian, Ubuntu and Alpine), drive
# firmware against a list of known firmware bugs kept here. Both happen on the server, so
# agents of every version profit from improvements. The agent's package list and the
# answers from OSV are treated as hostile like everything else from outside.
# ============================================================================

SEVERITY_LEVEL = {"high": "crit", "middle": "warn", "low": "info"}  # colours and dots
OSV_API = "https://api.osv.dev/v1"
OSV_TIMEOUT = 30
OSV_BATCH = 1000              # queries per querybatch request (the API's limit)
OSV_WORKERS = 8               # parallel record fetches; a kernel package alone has ~9,000
MAX_OSV_BYTES = 32 * 1024 * 1024
MAX_VULNS = 50000             # per host and check
MAX_PACKAGES = 20000
UPDATE_CHECK_SECONDS = 12 * 3600
UPDATE_RETRY_SECONDS = 3600
PKG_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._\-]{0,127}$")
PKG_VERSION = re.compile(r"^[A-Za-z0-9.+~:_\-]{1,128}$")
VULN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.:_\-]{1,63}$")
OS_KEY = re.compile(r"^[A-Z_]{1,32}$")
# Advisories that bundle several CVEs. Each of those CVEs has its own record too, which
# carries the rating, so the bundles are skipped instead of counted twice.
GROUPED_ADVISORIES = ("DSA-", "DLA-", "DTSA-", "USN-")
RATING_WORDS = {"negligible": "low", "unimportant": "low", "low": "low", "medium": "middle",
                "moderate": "middle", "high": "high", "important": "high", "critical": "high"}

# Known firmware bugs: model (regex, from the start), affected firmware (regex, whole),
# the fixed version ("" if there is no single one) and how critical the update is.
# Sources: the vendors' notes, and the warnings in smartmontools' drive database (drivedb.h)
# where they name the affected firmware. smartctl prints those warnings only as text, never in
# its JSON, so the server keeps its own list.
FIRMWARE_ADVISORIES: list[dict[str, str]] = [
    {"model": r"Samsung SSD 980 PRO\b", "firmware": r"3B2QGXA7", "fixed": "5B2QGXA7",
     "level": "high", "text": "Known firmware bug: the drive can suddenly become read-only. "
     "Samsung fixed it in 5B2QGXA7 (Samsung Magician). Back up before updating."},
    {"model": r"Samsung SSD 990 PRO\b", "firmware": r"0B2QJXD7", "fixed": "1B2QJXD7",
     "level": "high", "text": "Known firmware bug: the drive's health value drops quickly. "
     "Samsung fixed it in 1B2QJXD7 (Samsung Magician); health already lost does not return."},
    {"model": r"INTEL SSDSC2K[BG]0(19|38)T8\b", "firmware": r"XCV10100", "fixed": "XCV10110",
     "level": "high", "text": "Known firmware bug (D3-S4510/S4610, 1.92 and 3.84 TB): the drive "
     "stops responding after about 1,700 idle power-on hours. Fixed in XCV10110."},
    # From smartmontools' drive database
    {"model": r"(C400-MTFDDA[ACK](064|128|256|512)MAM|M4-CT(032|064|128|256|512)M4SSD[123])$",
     "firmware": r"000[129]|0109", "fixed": "0309", "level": "high",
     "text": "Known firmware bug (Crucial m4): the drive hangs after 5,184 power-on hours, and "
     "every hour after that. Fixed in 0309."},
    {"model": r"(MAXTOR )?STM3(500320|750330|1000340)AS?$", "firmware": r"MX15", "fixed": "MX1A",
     "level": "high", "text": "Known firmware bug (Seagate DiamondMax 22): the drive can become "
     "inaccessible after it is switched off and on. Fixed in MX1A."},
    {"model": r"ST3(500[368]20|640[35]30|750[36]30|1000340)AS?$",
     "firmware": r"AD14|SD1[5-9]|SD81", "fixed": "", "level": "high",
     "text": "Known firmware bug (Seagate Barracuda 7200.11), depending on when the drive was "
     "made: it can become inaccessible after it is switched off and on. Seagate's serial number "
     "check on its support site tells whether this drive is affected and which firmware fixes it."},
    {"model": r"ST9(2505610|3205620|5005620)AS$", "firmware": r"SD2[45]", "fixed": "SD28",
     "level": "high", "text": "Known firmware bug (Seagate Momentus XT): the drive can corrupt "
     "large files. Fixed in SD28."},
    {"model": r"SAMSUNG HD(155|204)UI$", "firmware": r".*", "fixed": "", "level": "middle",
     "text": "Known firmware bug (Samsung SpinPoint F4 EG): reading the drive's identity while it "
     "writes, as smartctl and hdparm do, can lose data. The fixed firmware kept the same version "
     "number, so mimamori cannot tell whether it is installed. If the patch from Seagate (which "
     "took over Samsung's drives) was never applied, apply it, or remove the drive from the "
     "agent until then."},
    {"model": r"ST(1000|1500|2000|2500|3000)DM00[1-3]-9YN16.$", "firmware": r"CC4[679CG]",
     "fixed": "", "level": "middle", "text": "Seagate has a newer firmware for this drive "
     "(Barracuda 7200.14); its download finder lists it by model."},
    {"model": r"ST3(25031|50032|75033|100034)0NS$", "firmware": r"MA07", "fixed": "",
     "level": "middle", "text": "Known problems with this firmware (Seagate Barracuda ES.2, "
     "Dell version). Dell support has the update."},
    {"model": r"Corsair Force LS SSD$", "firmware": r"S9FM01\.8", "fixed": "", "level": "middle",
     "text": "Corsair has a firmware update for this drive and strongly recommends it for some "
     "serial numbers; see Corsair's support page for the Force LS."},
]


def firmware_issue(model: str, firmware: str) -> dict:
    for adv in FIRMWARE_ADVISORIES:
        if firmware and re.match(adv["model"], model, re.I) \
                and re.fullmatch(adv["firmware"], firmware, re.I):
            return {"level": adv["level"], "fixed": adv["fixed"], "text": adv["text"]}
    return {}


def osv_ecosystem(os_release: dict, package_type: str) -> str:
    """The OSV ecosystem of a host, e.g. Debian:12, Ubuntu:24.04:LTS, Alpine:v3.20."""
    os_id = os_release.get("ID", "").lower()
    version = os_release.get("VERSION_ID", "")
    if package_type == "dpkg" and os_id in ("debian", "raspbian") and re.fullmatch(r"\d{1,3}", version):
        return f"Debian:{version}"
    if package_type == "dpkg" and os_id == "ubuntu" and re.fullmatch(r"\d\d\.\d\d", version):
        return f"Ubuntu:{version}:LTS" if "LTS" in os_release.get("VERSION", "") else f"Ubuntu:{version}"
    m = re.fullmatch(r"(\d{1,2}\.\d{1,3})(\.\d+)?", version)
    if package_type == "apk" and os_id == "alpine" and m:
        return f"Alpine:v{m.group(1)}"
    return ""


def parse_host(raw: Any) -> dict | None:
    """The host part of an agent report: OS and installed packages, checked and bounded."""
    if not isinstance(raw, dict):
        return None
    os_raw = raw.get("os_release") if isinstance(raw.get("os_release"), dict) else {}
    os_release = {k: clean_text(v) for k, v in list(os_raw.items())[:64]
                  if isinstance(k, str) and OS_KEY.match(k)}
    pk = raw.get("packages") if isinstance(raw.get("packages"), dict) else {}
    package_type = pk.get("type") if pk.get("type") in ("dpkg", "apk") else ""
    items = pk.get("list") if package_type and isinstance(pk.get("list"), list) else []
    packages = []
    for item in items[:MAX_PACKAGES]:
        if not isinstance(item, list):
            continue
        f = [clean_text(x, 200) for x in item[:5]] + [""] * 5
        if package_type == "dpkg":
            name, version, source, arch, status = f[:5]
            if not status.endswith(" installed"):  # removed, config files only, half-installed
                continue
            # "Source: glibc (2.36-9)" when the source version differs from the binary's
            src, _, src_version = source.partition(" ")
            src_version = src_version.strip("()")
        else:
            name, version, src, arch = f[:4]
            src_version = ""
        src, src_version = src or name, src_version or version
        if all(PKG_NAME.match(n) for n in (name, src)) and all(
                PKG_VERSION.match(v) for v in (version, src_version)):
            packages.append({"name": name, "version": version, "source": src,
                             "source_version": src_version, "arch": clean_text(arch, 32)})
    packages.sort(key=lambda p: (p["name"], p["arch"]))
    info = {
        "name": os_release.get("PRETTY_NAME") or " ".join(
            p for p in (os_release.get("NAME", ""), os_release.get("VERSION", "")) if p),
        "id": os_release.get("ID", "").lower()[:32],
        "version_id": os_release.get("VERSION_ID", "")[:32],
        "kernel": clean_text(raw.get("kernel"), 64),
        # A newer kernel is installed than the one running: the host needs a reboot
        "reboot": kernel_reboot(packages, clean_text(raw.get("kernel"), 64)),
        "package_type": package_type,
        "ecosystem": osv_ecosystem(os_release, package_type),
    }
    return {"os": info, "packages": packages,
            "upgrades": parse_available(raw.get("available"), packages)}


MAX_UPGRADES = 5000


def parse_available(raw: Any, packages: list[dict]) -> dict | None:
    """Regular updates from apt's package index, sent by agents from 0.3.8 on (when it is
    mounted): {"updated": time of the index, "list": [{name, arch, installed, available,
    source}]}. Like apt, the highest version wins; suites that apt does not upgrade to on its
    own (NotAutomatic: backports, experimental) only count for packages already installed
    from backports. Pins in /etc/apt/preferences are not known here. None without an index."""
    if not isinstance(raw, dict) or raw.get("type") != "apt" or not isinstance(raw.get("list"), list):
        return None
    installed = {(p["name"], p["arch"]): p for p in packages}
    best: dict[tuple[str, str], str] = {}
    for item in raw["list"][:MAX_PACKAGES * 4]:
        if not isinstance(item, list) or len(item) < 4:
            continue
        name, arch, version, flags = (clean_text(x, 200) for x in item[:4])
        p = installed.get((name, arch))
        if not p or not PKG_VERSION.match(version) or flags not in ("", "n", "nb"):
            continue
        if flags == "n" or (flags == "nb" and "bpo" not in p["version"]):
            continue
        if version_compare(version, p["version"]) > 0 and (
                (name, arch) not in best or version_compare(version, best[(name, arch)]) > 0):
            best[(name, arch)] = version
    updated = _num(raw.get("updated"))
    return {"updated": updated if updated and 0 < updated < 2**40 else None,
            "list": [{"name": n, "arch": a, "installed": installed[(n, a)]["version"],
                      "available": v, "source": installed[(n, a)]["source"]}
                     for (n, a), v in sorted(best.items())][:MAX_UPGRADES]}


FS_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$")
BLOCK_NAME = re.compile(r"^[A-Za-z0-9][\w.-]{0,63}$")
MAX_FILESYSTEMS = 32
MAX_BYTES = 1 << 62  # far beyond any filesystem; keeps hostile numbers out of SQLite


def parse_filesystems(raw: Any) -> list[dict] | None:
    """The "filesystems" part of an agent report, checked and bounded. None when the agent
    sent none (older agents, or nothing mounted under /host/fs): then nothing changes."""
    if not isinstance(raw, list):
        return None
    out: dict[str, dict] = {}
    for item in raw[:MAX_FILESYSTEMS]:
        if not isinstance(item, dict) or not FS_NAME.match(str(item.get("name", ""))):
            continue
        sizes = [_num(item.get(k)) for k in ("total", "used", "free")]
        if any(n is None or not 0 <= n <= MAX_BYTES for n in sizes) or not sizes[0]:
            continue
        disks = item.get("disks") if isinstance(item.get("disks"), list) else []
        block = clean_text(item.get("block"), 64)
        out[item["name"]] = {
            "name": item["name"], "fstype": clean_text(item.get("fstype"), 32),
            "source": clean_text(item.get("source"), 200),
            "block": block if BLOCK_NAME.match(block) else "",
            "disks": sorted({d for d in disks[:16] if isinstance(d, str) and BLOCK_NAME.match(d)}),
            "total": sizes[0], "used": min(sizes[1], sizes[0]), "free": min(sizes[2], sizes[0])}
    return list(out.values())


def fs_percent(fs: dict) -> int:
    """Used space in percent, rounded up like df; the space reserved for root counts as
    neither used nor free."""
    room = fs["used"] + fs["free"]
    return min(100, -(-fs["used"] * 100 // room)) if room else 0


def fs_level(percent: int, warn: int, crit: int) -> str:
    return "crit" if percent >= crit else "warn" if percent >= warn else ""


def disk_device(block: str) -> str:
    """The device smartctl reports for a whole disk: sda -> /dev/sda, nvme0n1 -> /dev/nvme0."""
    m = re.fullmatch(r"(nvme\d+)n\d+", block)
    return f"/dev/{m.group(1) if m else block}"


def fs_trend(points: Sequence[tuple[int, int]], free: int) -> dict | None:
    """How fast a filesystem fills: the change of its used space per week over the points
    (ts, used), and when it would be full at that pace. None for less than two days."""
    if len(points) < 2 or points[-1][0] - points[0][0] < 2 * DAY:
        return None
    (t0, u0), (t1, u1) = points[0], points[-1]
    per_day = (u1 - u0) / ((t1 - t0) / DAY)
    return {"per_week": int(per_day * 7), "days": (t1 - t0) // DAY,
            "full_in_days": int(free / per_day) if per_day > 0 else None}


def load_filesystems(db: "Database", warn: int, crit: int,
                     agent_id: str | None = None) -> dict[str, list[dict]]:
    """agent id -> its filesystems, each with percent, level and the drive devices it is on."""
    out: dict[str, list[dict]] = defaultdict(list)
    rows = db.all("SELECT * FROM filesystems WHERE ? IS NULL OR agent_id = ? "
                  "ORDER BY name COLLATE NOCASE", (agent_id, agent_id))
    for r in rows:
        fs = dict(r)
        fs["disks"] = json.loads(fs["disks"])
        fs["devices"] = [disk_device(d) for d in fs["disks"]]
        fs["percent"] = fs_percent(fs)
        fs["level"] = fs_level(fs["percent"], warn, crit)
        out[fs["agent_id"]].append(fs)
    return out


def human_bytes(n: int | None) -> str:
    if n is None:
        return ""
    for unit, size in (("TB", 10**12), ("GB", 10**9), ("MB", 10**6)):
        if n >= size:
            v = n / size
            return f"{v:.0f} {unit}" if v >= 10 or v == int(v) else f"{v:.1f} {unit}"
    return f"{n} B"


def _dpkg_order(c: str) -> int:
    if c.isdigit():
        return 0
    if c.isalpha():
        return ord(c)
    if c == "~":
        return -1
    return ord(c) + 256 if c else 0


def _verrevcmp(a: str, b: str) -> int:
    """dpkg's comparison of one version part (upstream version or revision)."""
    i = j = 0
    at = lambda s, k: s[k] if k < len(s) else ""  # noqa: E731
    while i < len(a) or j < len(b):
        while (at(a, i) and not at(a, i).isdigit()) or (at(b, j) and not at(b, j).isdigit()):
            diff = _dpkg_order(at(a, i)) - _dpkg_order(at(b, j))
            if diff:
                return diff
            i, j = i + 1, j + 1
        while at(a, i) == "0":
            i += 1
        while at(b, j) == "0":
            j += 1
        first_diff = 0
        while at(a, i).isdigit() and at(b, j).isdigit():
            first_diff = first_diff or ord(a[i]) - ord(b[j])
            i, j = i + 1, j + 1
        if at(a, i).isdigit():
            return 1
        if at(b, j).isdigit():
            return -1
        if first_diff:
            return first_diff
    return 0


def version_compare(a: str, b: str) -> int:
    """Debian version order (epoch:upstream-revision); close enough for Alpine's versions to
    pick the right fixed version."""
    def split(v: str) -> tuple[int, str, str]:
        epoch, sep, rest = v.partition(":")
        if not sep or not epoch.isdigit():
            epoch, rest = "0", v
        upstream, _, revision = rest.rpartition("-") if "-" in rest else (rest, "", "")
        return int(epoch[:9]), upstream, revision

    ea, ua, ra = split(a)
    eb, ub, rb = split(b)
    if ea != eb:
        return -1 if ea < eb else 1
    return _verrevcmp(ua, ub) or _verrevcmp(ra, rb)


_CVSS_AV = {"N": .85, "A": .62, "L": .55, "P": .2}
_CVSS_AC = {"L": .77, "H": .44}
_CVSS_UI = {"N": .85, "R": .62}
_CVSS_CIA = {"H": .56, "L": .22, "N": 0}


def cvss3_score(vector: str) -> float | None:
    """The base score of a CVSS 3.x vector (FIRST's specification)."""
    if not vector.startswith("CVSS:3"):
        return None
    m = dict(p.split(":", 1) for p in vector.split("/")[1:] if ":" in p)
    try:
        changed = m["S"] == "C"
        pr = {"N": .85, "L": .68 if changed else .62, "H": .5 if changed else .27}[m["PR"]]
        iss = 1 - (1 - _CVSS_CIA[m["C"]]) * (1 - _CVSS_CIA[m["I"]]) * (1 - _CVSS_CIA[m["A"]])
        exploitability = 8.22 * _CVSS_AV[m["AV"]] * _CVSS_AC[m["AC"]] * pr * _CVSS_UI[m["UI"]]
    except KeyError:
        return None
    impact = 7.52 * (iss - .029) - 3.25 * (iss - .02) ** 15 if changed else 6.42 * iss
    if impact <= 0:
        return 0.0
    raw = min((1.08 if changed else 1) * (impact + exploitability), 10)
    whole = round(raw * 100000)
    return whole / 100000 if whole % 10000 == 0 else (whole // 10000 + 1) / 10


def osv_severity(record: dict) -> tuple[str, str]:
    """(low|middle|high, how it was rated). The distribution's own rating comes first, as it
    knows how the package is built; then the CVSS score; unrated counts as middle."""
    severity = record.get("severity") if isinstance(record.get("severity"), list) else []
    for s in severity:
        if isinstance(s, dict) and s.get("type") == "Ubuntu":
            word = str(s.get("score", "")).lower()
            if word in RATING_WORDS:
                return RATING_WORDS[word], f"Ubuntu priority {word}"
    for a in record.get("affected") if isinstance(record.get("affected"), list) else []:
        urgency = _get(a, "ecosystem_specific", "urgency")
        word = re.sub(r"[^a-z]", "", urgency.lower()) if isinstance(urgency, str) else ""
        if word in RATING_WORDS:
            return RATING_WORDS[word], f"Debian urgency {word}"
    scores = [cvss3_score(s["score"]) for s in severity
              if isinstance(s, dict) and s.get("type") == "CVSS_V3" and isinstance(s.get("score"), str)]
    best = max((s for s in scores if s is not None), default=None)
    if best is not None:
        return ("high" if best >= 7 else "middle" if best >= 4 else "low"), f"CVSS {best:.1f}"
    word = str(_get(record, "database_specific", "severity") or "").lower()
    if word in RATING_WORDS:
        return RATING_WORDS[word], f"rated {word}"
    return "middle", "not rated yet"


# Kernel packages carry their version in the name (linux-image-6.8.0-31-generic,
# linux-modules-…, linux-headers-…), so several of them stay installed side by side
KERNEL_PACKAGE = re.compile(r"^linux-[a-z0-9-]*?\d+\.\d+")


def current_packages(packages: list[dict]) -> list[dict]:
    """The packages that count for missing updates. Of the kernels only the newest installed
    version of each source package counts: the older ones are left over from earlier updates
    (until "apt autoremove") and would otherwise show as missing an update forever."""
    newest: dict[str, str] = {}
    for p in packages:
        if KERNEL_PACKAGE.match(p["name"]):
            cur = newest.get(p["source"])
            if cur is None or version_compare(p["source_version"], cur) > 0:
                newest[p["source"]] = p["source_version"]
    return [p for p in packages if not KERNEL_PACKAGE.match(p["name"])
            or p["source_version"] == newest[p["source"]]]


def kernel_reboot(packages: list[dict], running: str) -> str:
    """The newer kernel version that is installed but not running yet, or ""."""
    image = next((p for p in packages if p["name"] in (f"linux-image-{running}",
                                                       f"linux-image-unsigned-{running}")), None)
    if not running or image is None:
        return ""
    newest = max((p["source_version"] for p in packages
                  if p["source"] == image["source"] and p["name"].startswith("linux-image-")),
                 key=cmp_to_key(version_compare))
    return newest if version_compare(newest, image["source_version"]) > 0 else ""


def reduce_vuln(record: Any) -> dict:
    """The part of an OSV record that is needed: rating, CVEs and fixed versions."""
    if not isinstance(record, dict):
        raise ValueError("not a vulnerability record")
    level, rating = osv_severity(record)
    fixed: dict[str, list[str]] = {}
    for a in record.get("affected") if isinstance(record.get("affected"), list) else []:
        eco, name = clean_text(_get(a, "package", "ecosystem"), 64), clean_text(_get(a, "package", "name"))
        if not eco.startswith(("Debian:", "Ubuntu:", "Alpine:")) or len(fixed) >= 1000:
            continue
        ranges = a.get("ranges") if isinstance(a.get("ranges"), list) else []
        versions = [ev["fixed"] for r in ranges if isinstance(r, dict)
                    for ev in (r.get("events") if isinstance(r.get("events"), list) else [])
                    if isinstance(ev, dict) and isinstance(ev.get("fixed"), str)
                    and PKG_VERSION.match(ev["fixed"])]
        if versions:
            fixed.setdefault(f"{eco}|{name}", []).extend(versions[:20])
    refs = [r for key in ("upstream", "aliases") if isinstance(record.get(key), list)
            for r in record[key]]
    cves = sorted({r for r in refs if isinstance(r, str) and re.fullmatch(r"CVE-\d{4}-\d{1,8}", r)})[:5]
    return {"level": level, "rating": rating, "cves": cves, "fixed": fixed,
            "summary": clean_text(record.get("summary") or record.get("details"), 200)}


def _osv(path: str, body: dict | None = None) -> Any:
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(f"{OSV_API}/{path}", data=data, method="POST" if data else "GET",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": f"mimamori/{VERSION}"})
    # A check makes thousands of requests: a single dropped or cut-off one is tried again
    for attempt in range(3):
        try:
            with _opener.open(req, timeout=OSV_TIMEOUT) as resp:
                if resp.status != 200:
                    raise RuntimeError(f"HTTP {resp.status}")
                raw = resp.read(MAX_OSV_BYTES + 1)
            if len(raw) > MAX_OSV_BYTES:
                raise RuntimeError("answer too large")
            return json.loads(raw)
        except urllib.error.HTTPError as exc:
            if exc.code != 429 and exc.code < 500 or attempt == 2:
                raise
        except (urllib.error.URLError, OSError, ValueError):
            if attempt == 2:
                raise
        time.sleep(2 ** attempt * 2)
    raise RuntimeError("unreachable")


def osv_query(ecosystem: str, packages: Sequence[tuple[str, str]],
              progress: Callable[[int, int], None] | None = None) -> dict[tuple[str, str], dict[str, str]]:
    """{(source package, version): {vulnerability id: modified}} of what affects them.
    progress(done, total) is called after each batch of the first page."""
    out: dict[tuple[str, str], dict[str, str]] = {}
    pending: list[tuple[tuple[str, str], str]] = [(p, "") for p in packages]
    for page in range(20):  # a package rarely needs a second page
        if not pending:
            break
        more = []
        for start in range(0, len(pending), OSV_BATCH):
            chunk = pending[start:start + OSV_BATCH]
            queries = [{"package": {"name": name, "ecosystem": ecosystem}, "version": version,
                        **({"page_token": token} if token else {})}
                       for (name, version), token in chunk]
            results = _osv("querybatch", {"queries": queries}).get("results")
            if not isinstance(results, list) or len(results) != len(chunk):
                raise RuntimeError("unexpected answer")
            for (pkg, _), result in zip(chunk, results):
                vulns = result.get("vulns") if isinstance(result, dict) else None
                for v in vulns if isinstance(vulns, list) else []:
                    if isinstance(v, dict) and isinstance(v.get("id"), str) and VULN_ID.match(v["id"]):
                        out.setdefault(pkg, {})[v["id"]] = clean_text(v.get("modified"), 40)
                token = result.get("next_page_token") if isinstance(result, dict) else None
                if isinstance(token, str) and 0 < len(token) <= 1000:
                    more.append((pkg, token))
            if progress and page == 0:
                progress(start + len(chunk), len(pending))
        pending = more
    return out


# ============================================================================
# Monitor: ingest agent reports, keep drive status, raise alerts, and run the
# periodic jobs (offline agents, retention, weekly report).
# ============================================================================

DEFAULT_SETTINGS: dict[str, Any] = {
    "scan_interval_minutes": 60,
    "agent_offline_minutes": 10,
    "growth_window_days": 7,
    "thresholds": {},
    "report_enabled": True,
    "report_weekday": 6,  # Sunday (Monday = 0)
    "report_time": "09:00",
    "report_last_sent": 0,  # last slot handled (sent or skipped)
    "report_delivered": 0,  # last time a report was actually sent
    "notify_rules": {},  # channel -> topic -> bool; missing entries use NOTIFY_TOPICS
    # Off until turned on: it sends package lists to an outside service (api.osv.dev)
    "updates_check_enabled": False,
    # "HH:MM": check once a day at this time; "" = every UPDATE_CHECK_SECONDS
    "updates_check_time": "",
    # A filesystem is filling up (medium) or almost full (critical) at this percentage used
    "fs_warn_percent": 85,
    "fs_crit_percent": 95,
    # Docker images: how often their registries are asked (hours, 0 = only on "Check")
    "docker_check_hours": 12,
    # "HH:MM": with docker_check_hours 24, check at this time of day; "" = 24 hours after the last
    "docker_check_time": "",
    # Part of every session; logging out raises it, which ends every session at once. The
    # session lives only in the signed cookie, so this is how the server can revoke it.
    "session_generation": 0,
}


# ============================================================================
# Status monitor: the server itself checks websites and services (HTTP(S), TCP, ping).
# The targets are typed in on the page, so they are treated as hostile input: only http(s)
# URLs and plain host names or addresses, no credentials in URLs, no redirects followed, and
# never loopback, link-local (cloud metadata), multicast or reserved addresses. Addresses in
# the home network are allowed on purpose, since that is what most people want to watch.
# The connection goes to the address that was checked, so DNS cannot swap it in between.
# ============================================================================

MONITOR_KINDS = {"http": "HTTP(S)", "tcp": "TCP port", "ping": "Ping"}
MONITOR_INTERVALS = {30: "30 seconds", 60: "1 minute", 120: "2 minutes", 300: "5 minutes",
                     600: "10 minutes", 1800: "30 minutes", 3600: "1 hour"}
MAX_MONITORS = 100
MONITOR_WORKERS = 8
MONITOR_SAMPLE_DAYS = 90
# Every single check is kept this long; older ones are summed up per hour, which keeps the
# database small (one row per hour instead of up to 120) with the same uptime and charts
MONITOR_RAW_HOURS = 48
MAX_URL = 2048
_LABEL = r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9])?"
HOST_NAME = re.compile(rf"^(?=.{{1,253}}$){_LABEL}(?:\.{_LABEL})*\.?$")
URL_CHARS = re.compile(r"^[\x21-\x7e]+$")
# Cloud metadata services outside link-local, and "this network"
BLOCKED_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "100.100.100.200/32", "fd00:ec2::254/128")]


class ProbeError(Exception):
    """A check that failed, with a message for the page and the notification."""


def check_host(raw: str) -> str:
    """A host name or IP address as typed in, or ValueError. IPv6 may come in brackets."""
    host = raw.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    try:
        return str(ipaddress.ip_address(host))
    except ValueError:
        pass
    if not HOST_NAME.match(host) or host.replace(".", "").isdigit():
        raise ValueError("Enter a host name like example.com or an IP address (names with "
                         "accents in their punycode form, xn--…).")
    return host.lower().rstrip(".")


def check_url(raw: str) -> str:
    """An http(s) URL as typed in, or ValueError."""
    url = raw.strip()
    if not url or len(url) > MAX_URL or not URL_CHARS.match(url):
        raise ValueError("Enter a URL like https://example.com/ (no spaces; names with "
                         "accents in their punycode form, xn--…).")
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("The URL must start with https:// or http://.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        # They would end up in the database and on the page
        raise ValueError("The URL must not contain a user name or password.")
    try:
        parts.port  # noqa: B018 - raises ValueError when it is not a number up to 65535
    except ValueError:
        raise ValueError("The port in the URL is not valid.") from None
    check_host(parts.hostname or "")
    return urllib.parse.urlunsplit((parts.scheme.lower(), parts.netloc, parts.path or "/",
                                    parts.query, ""))


def parse_expect(raw: str) -> str:
    """Status codes like "200-399" or "200,204,301-302", normalized, or ValueError."""
    out = []
    for part in raw.replace(" ", "").split(","):
        lo, dash, hi = part.partition("-")
        if not lo.isdigit() or (dash and not hi.isdigit()):
            raise ValueError("Status codes look like 200-399 or 200,204,301.")
        a, b = int(lo), int(hi or lo)
        if not 100 <= a <= b <= 599:
            raise ValueError("Status codes are between 100 and 599.")
        out.append(f"{a}-{b}" if a != b else str(a))
    if not out or len(out) > 20:
        raise ValueError("Enter one to twenty status codes or ranges.")
    return ",".join(out)


def code_expected(code: int, expect: str) -> bool:
    for part in expect.split(","):
        lo, _, hi = part.partition("-")
        if int(lo) <= code <= int(hi or lo):
            return True
    return False


NAT64 = ipaddress.ip_network("64:ff9b::/96")


def address_allowed(address: str) -> bool:
    ip = ipaddress.ip_address(address.split("%", 1)[0])
    if isinstance(ip, ipaddress.IPv6Address):
        # An IPv4 address inside IPv6 is checked as that address, so a gateway cannot be
        # used to reach a blocked one: mapped and NAT64 (DNS64 networks) stand for it,
        # 6to4 has to pass as well
        if ip.ipv4_mapped or ip in NAT64:
            ip = ip.ipv4_mapped or ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
        elif ip.sixtofour and not address_allowed(str(ip.sixtofour)):
            return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified
                or ip.is_reserved or any(ip in n for n in BLOCKED_NETWORKS))


def resolve(host: str, port: int | None) -> list[tuple[int, tuple]]:
    """The addresses of a host, all of them allowed, or ProbeError."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, UnicodeError):
        raise ProbeError(f"{host} was not found (DNS)") from None
    out: list[tuple[int, tuple]] = []
    for family, _, _, _, addr in infos:
        if family in (socket.AF_INET, socket.AF_INET6) and (family, addr) not in out:
            out.append((family, addr))
    if not out:
        raise ProbeError(f"{host} has no IPv4 or IPv6 address")
    for _, addr in out:
        if not address_allowed(addr[0]):
            where = addr[0] if addr[0] == host else f"{host} points to {addr[0]}"
            raise ProbeError(f"{where}: mimamori does not check loopback, link-local, "
                             "multicast or reserved addresses")
    return out[:4]


def _connect(addrs: list[tuple[int, tuple]], timeout: float) -> socket.socket:
    error: Exception | None = None
    for family, addr in addrs:
        sock = socket.socket(family, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(addr)
            return sock
        except OSError as exc:
            sock.close()
            error = exc
    raise error or OSError("no address")


def _tls(sock: socket.socket, host: str, verify: bool) -> tuple[ssl.SSLSocket, int | None]:
    """The TLS handshake; with verify, the certificate must be valid for the host, and its
    expiry is returned."""
    ctx = ssl.create_default_context()
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    if not verify:  # e.g. a self-signed certificate in the home network
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    tls = ctx.wrap_socket(sock, server_hostname=host)
    cert = tls.getpeercert() if verify else None
    expires = int(ssl.cert_time_to_seconds(cert["notAfter"])) \
        if cert and cert.get("notAfter") else None
    return tls, expires


class _Deadline:
    """A hard limit for a whole check: the socket timeout applies to each read only, so a
    server that sends one byte at a time could otherwise hold a worker for hours."""

    def __init__(self, seconds: float):
        self.seconds = seconds
        self.sock: socket.socket | None = None
        self.expired = False
        self._timer = threading.Timer(seconds, self._expire)
        self._timer.daemon = True

    def __enter__(self) -> "_Deadline":
        self._timer.start()
        return self

    def _expire(self) -> None:
        self.expired = True
        try:
            if self.sock is not None:
                self.sock.shutdown(socket.SHUT_RDWR)  # wakes up a blocked read
        except OSError:
            pass

    def __exit__(self, exc_type, exc, tb) -> None:
        self._timer.cancel()
        # Also without an error: the cut-off answer may have looked complete
        if self.expired:
            raise ProbeError(f"No complete answer within {self.seconds:.0f} s") from None


def _probe_error(exc: BaseException, timeout: int) -> str:
    if isinstance(exc, ProbeError):
        return str(exc)
    if isinstance(exc, ssl.SSLCertVerificationError):
        return f"Certificate not valid: {exc.verify_message or exc.reason}"
    if isinstance(exc, ssl.SSLError):
        return f"TLS handshake failed: {exc.reason or type(exc).__name__}"
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return f"No answer within {timeout} s"
    if isinstance(exc, ConnectionRefusedError):
        return "Connection refused"
    if isinstance(exc, ConnectionResetError):
        return "Connection reset"
    if isinstance(exc, http.client.HTTPException):
        return f"Not a valid HTTP answer ({type(exc).__name__})"
    if isinstance(exc, OSError):
        return exc.strerror or type(exc).__name__
    return type(exc).__name__


def probe_http(m: dict) -> dict:
    parts = urllib.parse.urlsplit(m["target"])
    https = parts.scheme == "https"
    host = parts.hostname or ""
    port = parts.port or (443 if https else 80)
    addrs = resolve(host, port)
    start = time.monotonic()
    sock: socket.socket = _connect(addrs, m["timeout"])
    expires = None
    try:
        with _Deadline(m["timeout"] * 2) as deadline:
            deadline.sock = sock
            if https:
                sock, expires = _tls(sock, host, bool(m["check_tls"]))
                deadline.sock = sock
            conn = http.client.HTTPConnection(host, port, timeout=m["timeout"])
            conn.sock = sock  # already connected to the checked address
            path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
            conn.request("GET", path, headers={
                "Host": parts.netloc, "User-Agent": f"mimamori/{VERSION} (status monitor)",
                "Accept": "*/*", "Connection": "close"})
            resp = conn.getresponse()  # only the status line and headers, never the body
            code = resp.status
            ms = int((time.monotonic() - start) * 1000)
            resp.close()
    finally:
        sock.close()
    ok = code_expected(code, m["expect"])
    return {"ok": ok, "ms": ms, "code": code, "tls_expires": expires,
            "error": "" if ok else f"HTTP {code}, expected {m['expect']}"}


def probe_tcp(m: dict) -> dict:
    addrs = resolve(m["target"], m["port"])
    start = time.monotonic()
    sock: socket.socket = _connect(addrs, m["timeout"])
    expires = None
    try:
        with _Deadline(m["timeout"] * 2) as deadline:
            deadline.sock = sock
            if m["check_tls"]:
                sock, expires = _tls(sock, m["target"], True)
            ms = int((time.monotonic() - start) * 1000)
    finally:
        sock.close()
    return {"ok": True, "ms": ms, "code": None, "tls_expires": expires, "error": ""}


def _icmp_checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack(f"!{len(data) // 2}H", data))
    s = (s >> 16) + (s & 0xFFFF)
    return ~(s + (s >> 16)) & 0xFFFF


def probe_ping(m: dict) -> dict:
    """One ICMP echo over an unprivileged ping socket: the container needs no capability,
    only the sysctl net.ipv4.ping_group_range, which Docker sets by default."""
    family, addr = resolve(m["target"], None)[0]
    v6 = family == socket.AF_INET6
    try:
        sock = socket.socket(family, socket.SOCK_DGRAM,
                             socket.IPPROTO_ICMPV6 if v6 else socket.IPPROTO_ICMP)
    except PermissionError:
        raise ProbeError("Ping is not allowed in this container "
                         "(sysctl net.ipv4.ping_group_range)") from None
    with sock:
        seq = secrets.randbelow(0xFFFF)
        payload = b"mimamori" + secrets.token_bytes(8)
        kind = 128 if v6 else 8
        header = struct.pack("!BBHHH", kind, 0, 0, 0, seq)
        # The kernel sets the identifier (and for IPv6 the checksum) of a ping socket
        packet = struct.pack("!BBHHH", kind, 0, 0 if v6 else _icmp_checksum(header + payload),
                             0, seq) + payload
        start = time.monotonic()
        deadline = start + m["timeout"]
        sock.sendto(packet, addr)
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError
            sock.settimeout(left)
            data = sock.recv(1024)
            if len(data) >= 8 and data[0] == (129 if v6 else 0) \
                    and struct.unpack("!H", data[6:8])[0] == seq and data[8:] == payload:
                break
    return {"ok": True, "ms": int((time.monotonic() - start) * 1000), "code": None,
            "tls_expires": None, "error": ""}


PROBES = {"http": probe_http, "tcp": probe_tcp, "ping": probe_ping}


def run_probe(m: dict) -> dict:
    """Checks one monitor; never raises."""
    try:
        return PROBES[m["kind"]](m)
    except Exception as exc:  # every failure is a result
        return {"ok": False, "ms": None, "code": None, "tls_expires": None,
                "error": _probe_error(exc, m["timeout"])[:200]}


def monitor_target(m: dict) -> str:
    """The target for pages and notifications: an URL without its query (which may carry a
    token), or host and port."""
    if m["kind"] == "http":
        parts = urllib.parse.urlsplit(m["target"])
        return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path, "", ""))
    host = f"[{m['target']}]" if ":" in m["target"] else m["target"]
    return f"{host}:{m['port']}" if m["kind"] == "tcp" else m["target"]


def rollup_monitor_samples(conn: sqlite3.Connection, now: int) -> None:
    """Sums up the checks older than MONITOR_RAW_HOURS per monitor and hour, and removes them.
    Can run again and again: a later part of an hour is added to what is there."""
    cutoff = (now - MONITOR_RAW_HOURS * 3600) // 3600 * 3600
    conn.execute(
        "INSERT INTO monitor_hours (monitor_id, hour, checks, ok, ms_sum, ms_count, ms_max) "
        "SELECT monitor_id, ts / 3600 * 3600, COUNT(*), SUM(ok), COALESCE(SUM(ms), 0), "
        "COUNT(ms), MAX(ms) FROM monitor_samples WHERE ts < ? "
        "GROUP BY monitor_id, ts / 3600 * 3600 "
        "ON CONFLICT (monitor_id, hour) DO UPDATE SET checks = checks + excluded.checks, "
        "ok = ok + excluded.ok, ms_sum = ms_sum + excluded.ms_sum, "
        "ms_count = ms_count + excluded.ms_count, "
        "ms_max = MAX(COALESCE(ms_max, 0), COALESCE(excluded.ms_max, 0))", (cutoff,))
    conn.execute("DELETE FROM monitor_samples WHERE ts < ?", (cutoff,))


def monitor_uptime(db: "Database", since: int,
                   monitor_id: int | None = None) -> dict[int, float]:
    """monitor id -> share of its checks since `since` that were up (monitors without checks
    are left out), from the single checks and the hourly sums."""
    only = "AND monitor_id = ?" if monitor_id is not None else ""
    args: tuple = (since, monitor_id) if monitor_id is not None else (since,)
    rows = db.all(
        "SELECT monitor_id, SUM(up) AS up, SUM(n) AS n FROM ("
        "SELECT monitor_id, SUM(ok) AS up, COUNT(*) AS n FROM monitor_samples "
        f"WHERE ts >= ? {only} GROUP BY monitor_id UNION ALL "
        "SELECT monitor_id, SUM(ok), SUM(checks) FROM monitor_hours "
        f"WHERE hour >= ? {only} GROUP BY monitor_id) GROUP BY monitor_id", args + args)
    return {r["monitor_id"]: r["up"] / r["n"] for r in rows if r["n"]}


def monitor_history(db: "Database", monitor_id: int, since: int,
                    hourly: bool) -> list[dict]:
    """The checks since `since`, each as {ts, checks, ok, ms_sum, ms_count, ms_max}: single
    checks, or with `hourly` everything summed up per hour."""
    if not hourly:
        return [{"ts": r["ts"], "checks": 1, "ok": r["ok"], "ms_sum": r["ms"] or 0,
                 "ms_count": 0 if r["ms"] is None else 1, "ms_max": r["ms"]}
                for r in db.all("SELECT ts, ok, ms FROM monitor_samples WHERE monitor_id = ? "
                                "AND ts >= ? ORDER BY ts", (monitor_id, since))]
    return [dict(r) for r in db.all(
        "SELECT hour AS ts, SUM(checks) AS checks, SUM(ok) AS ok, SUM(ms_sum) AS ms_sum, "
        "SUM(ms_count) AS ms_count, MAX(ms_max) AS ms_max FROM ("
        "SELECT ts / 3600 * 3600 AS hour, COUNT(*) AS checks, SUM(ok) AS ok, "
        "COALESCE(SUM(ms), 0) AS ms_sum, COUNT(ms) AS ms_count, MAX(ms) AS ms_max "
        "FROM monitor_samples WHERE monitor_id = ? AND ts >= ? GROUP BY 1 UNION ALL "
        "SELECT hour, checks, ok, ms_sum, ms_count, ms_max FROM monitor_hours "
        "WHERE monitor_id = ? AND hour >= ?) GROUP BY hour ORDER BY hour",
        (monitor_id, since, monitor_id, since))]


# ============================================================================
# Docker images: the server asks the image's registry (Docker Hub, GHCR, …) whether a newer
# version exists. Nothing is pulled and nothing on the hosts changes: you update by hand and
# confirm it on the page. The agents are not involved and get no new rights.
# Image names are typed in on the page, so the rules of the status monitor apply: HTTPS
# only with a valid certificate, never loopback, link-local or reserved addresses, and the
# connection goes to the address that was checked. Public images only: no registry
# passwords are stored, and tokens the registry hands out are kept in memory for one check.
# ============================================================================

IMAGE_TRACKS = {
    "stable": "Newer stable versions",
    "major": "Newer stable versions with the same major version (e.g. 16.x of PostgreSQL 16)",
    "beta": "Newer versions, betas and release candidates included",
    "digest": "This tag (e.g. latest or beta): tell me when it points to a new image",
}
IMAGE_CHECK_HOURS = {0: "only when I click Check", 6: "every 6 hours", 12: "every 12 hours",
                     24: "once a day"}
MAX_IMAGES = 100
IMAGE_WORKERS = 2
REGISTRY_TIMEOUT = 15
MAX_REGISTRY_BYTES = 4 * 1024 * 1024
MAX_TAG_PAGES = 20             # of 1,000 tags each
MAX_TAGS = 50_000              # in all: a hostile registry must not fill the memory
MAX_NEWER = 20
MAX_TOKEN = 8192
DOCKER_HUB_NAMES = ("docker.io", "index.docker.io", "registry-1.docker.io",
                    "registry.hub.docker.com")
_COMPONENT = r"[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*"
IMAGE_PATH = re.compile(rf"^{_COMPONENT}(?:/{_COMPONENT}){{0,7}}$")
IMAGE_TAG = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
IMAGE_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
TOKEN_CHARS = re.compile(r"^[\x21-\x7e]+$")
# 1.2.3, v1.2, 0.3.3-beta.1, 5.0rc2, 1.27.2-alpine, 4.0.11.2680-ls250 …
VERSION_TAG = re.compile(r"^(v?)(\d{1,9}(?:\.\d{1,9}){0,3})"
                         r"(?:[-_.]?(alpha|beta|preview|pre|rc)(?:[-_.]?(\d{1,9}))?(?![a-z]))?"
                         r"((?:[-_.][A-Za-z0-9._-]*)?)$", re.I)
PRE_ORDER = {"alpha": 0, "beta": 1, "pre": 2, "preview": 2, "rc": 3}
MANIFEST_TYPES = ("application/vnd.oci.image.index.v1+json",
                  "application/vnd.docker.distribution.manifest.list.v2+json",
                  "application/vnd.oci.image.manifest.v1+json",
                  "application/vnd.docker.distribution.manifest.v2+json")


class RegistryError(ProbeError):
    """A check of an image that failed, with a message for the page."""


def parse_image(raw: str) -> tuple[str, str]:
    """An image as typed in ("nginx", "ghcr.io/owner/app:1.2") as the stored name
    ("docker.io/library/nginx") and the tag that came with it ("" if none), or ValueError."""
    ref = raw.strip()
    if not ref or len(ref) > 255 or not URL_CHARS.match(ref) or "://" in ref:
        raise ValueError("Enter the image like nginx, linuxserver/sonarr or "
                         "ghcr.io/owner/app, without https://.")
    if "@" in ref:
        raise ValueError("Enter the image with a version, not with a digest (@sha256:…).")
    first, sep, rest = ref.partition("/")
    if sep and ("." in first or ":" in first or first.lower() == "localhost"):
        registry, path = first.lower(), rest
    else:
        registry, path = "docker.io", ref
    tag = ""
    if ":" in path.rsplit("/", 1)[-1]:
        path, tag = path.rsplit(":", 1)
        if not IMAGE_TAG.match(tag):
            raise ValueError("The version after the colon is not a valid tag.")
    if not IMAGE_PATH.match(path):
        raise ValueError("The image name may only contain lower-case letters, digits, "
                         "dots, dashes and slashes, like owner/app.")
    if registry in DOCKER_HUB_NAMES:
        registry = "docker.io"
        if "/" not in path:
            path = "library/" + path  # official images
    else:
        host, _, port = registry.rpartition(":") if registry.count(":") == 1 else (registry, "", "")
        check_host(host)
        if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
            raise ValueError("The port of the registry is not valid.")
    return f"{registry}/{path}", tag


def image_display(image: str) -> str:
    """The name as you would type it: nginx, owner/app or ghcr.io/owner/app."""
    if image.startswith("docker.io/library/") and image.count("/") == 2:
        return image[len("docker.io/library/"):]
    return image.removeprefix("docker.io/")


def parse_version_tag(tag: str) -> dict | None:
    """The parts of a tag that is a version number, or None (latest, stable, bookworm …)."""
    m = VERSION_TAG.match(tag)
    if not m:
        return None
    prefix, nums, pre, pre_n, variant = m.groups()
    variant = variant.lower()
    return {"prefix": prefix.lower(), "nums": tuple(int(n) for n in nums.split(".")),
            "pre": (PRE_ORDER[pre.lower()], int(pre_n or 0)) if pre else None,
            # e.g. "-alpine" or "-ls#": only tags of the same kind are compared, and numbers
            # in it (a build number such as -ls250) count after the version
            "shape": re.sub(r"\d+", "#", variant),
            "build": tuple(int(n) for n in re.findall(r"\d+", variant)[:8])}


def _version_key(v: dict) -> tuple:
    # A release comes after its own betas and release candidates
    return v["nums"], v["pre"] is None, v["pre"] or (0, 0), v["build"]


def newer_versions(current: str, tags: Iterable[Any], track: str) -> list[str]:
    """The tags newer than `current` that fit the track, newest first (at most MAX_NEWER).
    Only tags of the same form count: 1.27.2-alpine is followed by 1.27.3-alpine, not by
    1.27.3 or by the floating tag 1.27."""
    cur = parse_version_tag(current)
    if cur is None:
        return []
    found = []
    for tag in tags:
        if not isinstance(tag, str) or not IMAGE_TAG.match(tag):
            continue
        v = parse_version_tag(tag)
        if (v is None or v["prefix"] != cur["prefix"] or len(v["nums"]) != len(cur["nums"])
                or v["shape"] != cur["shape"]):
            continue
        if track != "beta" and v["pre"] is not None:
            continue
        if track == "major" and v["nums"][0] != cur["nums"][0]:
            continue
        if _version_key(v) > _version_key(cur):
            found.append((_version_key(v), tag))
    found.sort(reverse=True)
    return [tag for _, tag in found[:MAX_NEWER]]


def registry_location(image: str) -> tuple[str, str]:
    """The base URL of the registry API and the repository, for a stored image name."""
    registry, repo = image.split("/", 1)
    return f"https://{'registry-1.docker.io' if registry == 'docker.io' else registry}", repo


def _registry_request(url: str, headers: dict[str, str],
                      method: str = "GET") -> tuple[int, dict[str, str], bytes]:
    """One HTTPS request to a checked address; the answer is limited in size and time."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme != "https" or parts.username is not None or not parts.hostname:
        raise RegistryError("The registry sent mimamori to an address that is not https://")
    try:
        host = check_host(parts.hostname)
        port = parts.port or 443
    except ValueError:
        raise RegistryError("The registry sent mimamori to an invalid address") from None
    addrs = resolve(host, port)
    sock: socket.socket = _connect(addrs, REGISTRY_TIMEOUT)
    try:
        with _Deadline(REGISTRY_TIMEOUT * 2) as deadline:
            deadline.sock = sock
            sock, _ = _tls(sock, host, True)
            deadline.sock = sock
            conn = http.client.HTTPConnection(host, port, timeout=REGISTRY_TIMEOUT)
            conn.sock = sock  # already connected to the checked address
            path = urllib.parse.urlunsplit(("", "", parts.path or "/", parts.query, ""))
            conn.request(method, path, headers={
                "Host": parts.netloc, "User-Agent": f"mimamori/{VERSION} (image check)",
                "Connection": "close", **headers})
            resp = conn.getresponse()
            body = b"" if method == "HEAD" else resp.read(MAX_REGISTRY_BYTES + 1)
            if len(body) > MAX_REGISTRY_BYTES:
                raise RegistryError("The registry's answer is too large")
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, body
    finally:
        sock.close()


class RegistryClient:
    """Reads the tags and digests of one public image. Bearer tokens the registry hands out
    (anonymous, pull only) are sent only to the host that asked for them."""

    def __init__(self, image: str):
        self.base, self.repo = registry_location(image)
        self.tokens: dict[str, str] = {}

    def fetch(self, path: str, method: str = "GET",
              accept: str = "application/json") -> tuple[int, dict[str, str], bytes]:
        url = urllib.parse.urljoin(self.base, path)
        asked: set[str] = set()
        for _ in range(6):
            netloc = urllib.parse.urlsplit(url).netloc.lower()
            headers = {"Accept": accept}
            if netloc in self.tokens:
                headers["Authorization"] = f"Bearer {self.tokens[netloc]}"
            status, hdrs, body = _registry_request(url, headers, method)
            if status in (301, 302, 303, 307, 308) and hdrs.get("location"):
                url = urllib.parse.urljoin(url, hdrs["location"])  # checked by the next request
                continue
            if status == 401 and netloc not in asked:
                asked.add(netloc)
                self.tokens[netloc] = self._token(hdrs.get("www-authenticate", ""))
                continue
            return status, hdrs, body
        raise RegistryError("Too many redirects")

    def _token(self, challenge: str) -> str:
        scheme, _, rest = challenge.strip().partition(" ")
        if scheme.lower() != "bearer":
            raise RegistryError("The registry wants a user name and password. mimamori only "
                                "checks public images.")
        params = dict(re.findall(r'(\w+)="([^"]*)"', rest))
        realm = params.get("realm", "")
        if not realm.startswith("https://"):
            raise RegistryError("The registry's login address is not https://")
        query = {k: params[k] for k in ("service", "scope") if params.get(k)}
        query.setdefault("scope", f"repository:{self.repo}:pull")
        url = realm + ("&" if "?" in realm else "?") + urllib.parse.urlencode(query)
        status, _, body = _registry_request(url, {"Accept": "application/json"})
        if status != 200:
            raise RegistryError(f"The registry gave no access token (HTTP {status})")
        try:
            data = json.loads(body)
            token = data.get("token") or data.get("access_token") if isinstance(data, dict) \
                else None
        except ValueError:
            token = None
        if not isinstance(token, str) or not 0 < len(token) <= MAX_TOKEN \
                or not TOKEN_CHARS.match(token):
            raise RegistryError("The registry gave no usable access token")
        return token

    @staticmethod
    def _check(status: int) -> None:
        if status == 200:
            return
        if status in (401, 403):
            raise RegistryError("The registry refused access: the image is private or "
                                "does not exist")
        if status == 404:
            raise RegistryError("The registry does not know this image or tag")
        if status == 429:
            raise RegistryError("The registry asks to slow down (HTTP 429); the next check "
                                "tries again")
        raise RegistryError(f"The registry answered HTTP {status}")

    def tags(self) -> list[str]:
        path = f"/v2/{self.repo}/tags/list?n=1000"
        tags: list[str] = []
        for _ in range(MAX_TAG_PAGES):
            status, hdrs, body = self.fetch(path)
            self._check(status)
            try:
                data = json.loads(body)
            except ValueError:
                raise RegistryError("The registry's tag list is not valid JSON") from None
            page = data.get("tags") if isinstance(data, dict) else None
            if page is not None and not isinstance(page, list):
                raise RegistryError("The registry's tag list is not valid")
            if len(tags) + len(page or []) > MAX_TAGS:
                raise RegistryError(f"The image has more than {MAX_TAGS:,} tags")
            tags += [t for t in page or [] if isinstance(t, str) and IMAGE_TAG.match(t)]
            link = re.match(r'\s*<([^>]+)>\s*;\s*rel="?next"?', hdrs.get("link", ""))
            if not link:
                return tags
            nxt = urllib.parse.urlsplit(urllib.parse.urljoin(self.base, link.group(1)))
            # Only further pages of the same list
            if nxt.netloc and nxt.netloc.lower() != urllib.parse.urlsplit(self.base).netloc \
                    or nxt.path != f"/v2/{self.repo}/tags/list":
                raise RegistryError("The registry's next page is somewhere else")
            path = urllib.parse.urlunsplit(("", "", nxt.path, nxt.query, ""))
        raise RegistryError(f"The registry's tag list has more than {MAX_TAG_PAGES} pages")

    def digest(self, tag: str) -> str:
        """The digest the tag points to now. HEAD first: Docker Hub does not count it as a
        pull, so it does not use up the hourly limit."""
        path = f"/v2/{self.repo}/manifests/{tag}"
        accept = ", ".join(MANIFEST_TYPES)
        status, hdrs, _ = self.fetch(path, "HEAD", accept)
        digest = hdrs.get("docker-content-digest", "")
        if status == 200 and IMAGE_DIGEST.match(digest):
            return digest
        status, hdrs, body = self.fetch(path, "GET", accept)
        self._check(status)
        digest = hdrs.get("docker-content-digest", "")
        return digest if IMAGE_DIGEST.match(digest) else \
            "sha256:" + hashlib.sha256(body).hexdigest()


def fetch_image_state(img: dict) -> dict:
    """What the registry says about one image: {"tags": […]} or, for a followed tag,
    {"digest": "sha256:…"}; {"error": "…"} when that fails. Never raises."""
    try:
        client = RegistryClient(img["image"])
        if img["track"] == "digest":
            return {"digest": client.digest(img["version"])}
        return {"tags": client.tags()}
    except Exception as exc:  # every failure is a result
        return {"error": _probe_error(exc, REGISTRY_TIMEOUT)[:200]}


# ============================================================================
# Push checks: a backup (e.g. Backrest), a cron job or any other system calls a secret URL
# when it ran, the way healthchecks.io works: POST …/<secret> when it succeeded, …/start when
# it begins, …/fail when it failed, …/log for a note and …/<exit code>. mimamori alerts on a
# failure, and when no success comes in time, which also catches a job that never started.
# The URL is the only credential (Backrest's Healthchecks hook can send nothing else): 256
# random bits, stored only as a hash, shown once. These routes are public, so they accept
# only POST, read a small body, and count unknown secrets against the sender like failed
# logins.
# ============================================================================

PUSH_INTERVALS = {3600: "1 hour", 6 * 3600: "6 hours", 12 * 3600: "12 hours",
                  86400: "1 day", 2 * 86400: "2 days", 7 * 86400: "1 week",
                  30 * 86400: "30 days"}
PUSH_KINDS = ("success", "start", "fail", "log")
MAX_HEARTBEATS = 100
MAX_PUSH_BODY = 10 * 1024
MAX_PUSH_MESSAGE = 1000
PUSH_PER_HOUR = 120           # pings per check and hour that are taken; more get 429
PUSH_HISTORY_DAYS = 90
PUSH_TOKEN = re.compile(r"^[A-Za-z0-9_-]{43}$")
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def push_token_hash(token: str) -> str:
    return hashlib.sha256(b"mimamori push\0" + token.encode()).hexdigest()


def new_push_token() -> tuple[str, str]:
    """A new secret for a push URL and its hash."""
    token = secrets.token_urlsafe(32)  # 43 characters
    return token, push_token_hash(token)


# Read-only tokens for /api/v1/: "mmr_" and 43 random characters, kept only as a hash
API_TOKEN = re.compile(r"^mmr_[A-Za-z0-9_-]{43}$")
API_VERSION = 1


def api_token_hash(token: str) -> str:
    return hashlib.sha256(b"mimamori api\0" + token.encode()).hexdigest()


def new_api_token() -> tuple[str, str]:
    """A new read-only API token and its hash."""
    token = "mmr_" + secrets.token_urlsafe(32)
    return token, api_token_hash(token)


def push_message(raw: bytes) -> str:
    """The body of a ping as a note for the page: text only, no control characters."""
    text = raw[:MAX_PUSH_BODY].decode("utf-8", "replace")
    text = _CONTROL.sub(" ", text.replace("\r\n", "\n")).strip()
    return text[:MAX_PUSH_MESSAGE]


def push_deadline(hb: dict) -> int:
    """When the check is overdue without another success."""
    return max(hb["last_success"] or 0, hb["armed"]) + hb["interval"] + hb["grace"]


def human_duration(seconds: int) -> str:
    seconds = max(0, int(seconds))
    if seconds < 90:
        return f"{seconds} s"
    if seconds < 5400:
        return f"{round(seconds / 60)} min"
    if seconds < 2 * DAY:
        return f"{round(seconds / 3600)} h"
    return f"{round(seconds / DAY)} days"


def kind_label(kind: str) -> str:
    return {"hdd": "HDD", "ssd": "SSD", "nvme": "NVMe"}.get(kind, "Drive")


def drive_name(drive: dict) -> str:
    return f"{drive['model'] or 'Unknown drive'} · {drive['device'].removeprefix('/dev/')}"


def _baseline(conn, drive_id: int, sample_id: int, before_ts: int):
    """The sample growth is measured against: the newest one older than the growth
    window, or else the oldest one before `sample_id`."""
    return conn.execute(
        "SELECT * FROM samples WHERE drive_id = ? AND ts <= ? AND id < ? "
        "ORDER BY ts DESC, id DESC LIMIT 1", (drive_id, before_ts, sample_id)).fetchone() \
        or conn.execute("SELECT * FROM samples WHERE drive_id = ? AND id < ? ORDER BY id LIMIT 1",
                        (drive_id, sample_id)).fetchone()


def _advice(t: dict) -> str:
    metric = t["metric"]
    if t["kind"] == "resolved":
        return "Back within thresholds."
    if metric in {"reallocated", "pending", "uncorrectable", "media_errors"}:
        return ("The drive is remapping or failing to read sectors. "
                "Back up what lives on it and plan a replacement.")
    if metric == "crc_errors":
        return "Interface CRC errors usually mean a loose or bad cable, not a failing drive."
    if metric == "temp":
        return "Check airflow and fans around the drive."
    if metric == "wear":
        return "The SSD is nearing the end of its rated endurance."
    return "Check the drive's details in mimamori."


class Monitor:
    def __init__(self, db: Database, cfg: Config, notifier: Notifier):
        self.db = db
        self.cfg = cfg
        self.notifier = notifier
        try:
            self.tz: dt.tzinfo = ZoneInfo(cfg.timezone)
        except (ZoneInfoNotFoundError, ValueError):
            log.warning("Unknown time zone %r, using UTC", cfg.timezone)
            self.tz = dt.timezone.utc
        self._stop = threading.Event()
        # Agent id -> percent done of the update check running right now, for the page
        self._progress: dict[str, int] = {}
        self._progress_lock = threading.Lock()
        # Status monitor: the ids being checked right now, so none is checked twice at once
        self._monitor_running: set[int] = set()
        self._monitor_lock = threading.Lock()
        self._monitor_pool = ThreadPoolExecutor(MONITOR_WORKERS, thread_name_prefix="status")
        # Docker images: the same for the registry checks
        self._image_running: set[int] = set()
        self._image_lock = threading.Lock()
        self._image_pool = ThreadPoolExecutor(IMAGE_WORKERS, thread_name_prefix="docker")

    def clock(self, ts: int) -> str:
        return dt.datetime.fromtimestamp(ts, self.tz).strftime("%H:%M")

    def setting(self, key: str) -> Any:
        return self.db.get_setting(key, DEFAULT_SETTINGS[key])

    def thresholds_for(self, drive: dict | None) -> dict:
        return merge_thresholds(self.setting("thresholds"),
                                json.loads(drive["overrides"]) if drive else None)

    def notify_rules(self) -> dict[str, dict[str, bool]]:
        saved = self.setting("notify_rules")
        saved = saved if isinstance(saved, dict) else {}
        out = {}
        for channel in CHANNELS:
            mine = saved.get(channel) if isinstance(saved.get(channel), dict) else {}
            out[channel] = {t: bool(mine.get(t, default)) for t, (_, default) in NOTIFY_TOPICS.items()}
        return out

    def channels_for(self, topics: set[str] | None) -> list[str] | None:
        """The channels that want any of these topics; None (no topics) means all."""
        if topics is None:
            return None
        rules = self.notify_rules()
        return [c for c in CHANNELS if any(rules[c].get(t) for t in topics)]

    # agents ---------------------------------------------------------------
    def heartbeat(self, agent: dict, version: str, hostname: str) -> dict:
        self.db.execute("UPDATE agents SET last_seen = ?, agent_version = ?, hostname = ?, "
                        "scan_requested = 0 WHERE id = ?",
                        (int(time.time()), version, hostname, agent["id"]))
        if agent["offline_alerted"]:
            self.db.execute("UPDATE agents SET offline_alerted = 0 WHERE id = ?", (agent["id"],))
            self._alert(agent["id"], None, "agent_online", "ok",
                        f"{agent['name']} is back online", "Reports are coming in again.",
                        topics={"agent"})
        return {"scan_interval": int(self.setting("scan_interval_minutes")) * 60,
                "heartbeat_interval": HEARTBEAT_SECONDS,
                "scan_now": bool(agent["scan_requested"])}

    def request_scan(self) -> None:
        self.db.execute("UPDATE agents SET scan_requested = 1")

    # reports --------------------------------------------------------------
    def ingest(self, agent: dict, payload: dict) -> int:
        """Store one scan report from an agent. Returns the number of drives seen."""
        devices = payload.get("devices")
        if not isinstance(devices, list):
            raise ValueError("devices must be a list")
        records = [rec for item in devices[:MAX_DEVICES] if isinstance(item, dict)
                   for rec in [parse_smart(item.get("smartctl"), clean_text(item.get("device")))]
                   if rec]
        host = parse_host(payload.get("host"))  # agents from 0.2.2 on, when mounted
        filesystems = parse_filesystems(payload.get("filesystems"))  # from 0.3.2 on
        now = int(time.time())
        pending_alerts: list[tuple] = []
        seen_ids: set[int] = set()
        window = int(self.setting("growth_window_days")) * DAY
        global_thresholds = self.setting("thresholds")

        with self.db.transaction() as conn:
            conn.execute("UPDATE agents SET last_report = ?, last_seen = ? WHERE id = ?",
                         (now, now, agent["id"]))
            if host:
                packages = json.dumps(host["packages"], separators=(",", ":"))
                digest = hashlib.sha256((host["os"]["ecosystem"] + packages).encode()).hexdigest()
                # A changed package list is checked again right away
                conn.execute(
                    """INSERT INTO hosts (agent_id, os_info, packages, packages_hash, reported,
                                          upgrades)
                       VALUES (?, ?, ?, ?, ?, ?)
                       ON CONFLICT (agent_id) DO UPDATE SET
                           os_info = excluded.os_info, packages = excluded.packages,
                           packages_hash = excluded.packages_hash, reported = excluded.reported,
                           upgrades = excluded.upgrades,
                           checked = CASE WHEN hosts.packages_hash = excluded.packages_hash
                                     THEN hosts.checked END""",
                    (agent["id"], json.dumps(host["os"]), packages, digest, now,
                     json.dumps(host["upgrades"]) if host["upgrades"] is not None else ""))
            if filesystems is not None:
                pending_alerts += self._store_filesystems(conn, agent, filesystems, now)
            for rec in records:
                if not rec["serial"]:
                    if rec["standby"] and rec["device"]:
                        cur = conn.execute("UPDATE drives SET last_seen = ?, standby = 1 "
                                           "WHERE agent_id = ? AND device = ? RETURNING id",
                                           (now, agent["id"], rec["device"]))
                        seen_ids.update(r["id"] for r in cur.fetchall())
                    continue
                drive = conn.execute(
                    """INSERT INTO drives (agent_id, serial, model, device, kind, capacity, rpm,
                                           firmware, first_seen, last_seen, standby)
                       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0)
                       ON CONFLICT (agent_id, serial) DO UPDATE SET
                           model = excluded.model, device = excluded.device, kind = excluded.kind,
                           capacity = excluded.capacity, rpm = excluded.rpm,
                           firmware = excluded.firmware, last_seen = excluded.last_seen, standby = 0
                       RETURNING *""",
                    (agent["id"], rec["serial"], rec["model"], rec["device"], rec["kind"],
                     rec["capacity"], rec["rpm"], rec["firmware"], now, now)).fetchone()
                seen_ids.add(drive["id"])
                fw = firmware_issue(rec["model"], rec["firmware"])
                if fw != json.loads(drive["firmware_issue"]):
                    conn.execute("UPDATE drives SET firmware_issue = ? WHERE id = ?",
                                 (json.dumps(fw), drive["id"]))
                    if fw:
                        pending_alerts.append((
                            drive, "firmware", SEVERITY_LEVEL[fw["level"]],
                            f"{drive_name(dict(drive))}: firmware {rec['firmware']} should be "
                            f"updated" + (f" to {fw['fixed']}" if fw["fixed"] else ""),
                            fw["text"], {f"updates_{fw['level']}"}))
                sample = {f: rec[f] for f in SAMPLE_FIELDS}
                if sample["smart_passed"] is not None:
                    sample["smart_passed"] = int(sample["smart_passed"])
                sample_id = conn.execute(
                    f"INSERT INTO samples (drive_id, ts, {', '.join(SAMPLE_FIELDS)}, attrs) "
                    f"VALUES (?, ?, {', '.join('?' * len(SAMPLE_FIELDS))}, ?)",
                    (drive["id"], now, *sample.values(), json.dumps(rec["attrs"]))).lastrowid
                baseline = _baseline(conn, drive["id"], sample_id, now - window)
                issues = find_issues(sample, dict(baseline) if baseline else None, drive["kind"],
                                     merge_thresholds(global_thresholds,
                                                      json.loads(drive["overrides"])),
                                     temp=not drive["temp_ignored"])
                pending_alerts += self._apply_issues(conn, drive, issues)

            # Drives this agent used to have but did not report: missing
            for drive in conn.execute("SELECT * FROM drives WHERE agent_id = ?",
                                      (agent["id"],)).fetchall():
                issues = json.loads(drive["issues"])
                if drive["id"] in seen_ids or "missing" in issues:
                    continue
                issues["missing"] = {"level": "crit", "value": drive["last_seen"],
                                     "text": f"Not responding since {self.clock(drive['last_seen'])}"}
                conn.execute("UPDATE drives SET issues = ?, status = 'missing', summary = ? "
                             "WHERE id = ?",
                             (json.dumps(issues), issues["missing"]["text"], drive["id"]))
                pending_alerts.append((drive, "missing", "crit",
                                       f"{drive_name(dict(drive))} stopped responding",
                                       "The drive was not in the last report from its agent.",
                                       {"drive_high"}))

        for drive, kind, level, title, detail, topics in pending_alerts:
            self._alert(agent["id"], dict(drive) if drive else None, kind, level, title, detail,
                        topics=topics)
        return len(seen_ids)

    def _store_filesystems(self, conn, agent: dict, filesystems: list[dict],
                           now: int) -> list[tuple]:
        """Keeps the reported filesystems (and forgets those no longer mounted), records their
        history and returns an alert for each one that crossed a limit."""
        warn, crit = int(self.setting("fs_warn_percent")), int(self.setting("fs_crit_percent"))
        old = {r["name"]: r["level"] for r in conn.execute(
            "SELECT name, level FROM filesystems WHERE agent_id = ?", (agent["id"],))}
        names = [f["name"] for f in filesystems]
        conn.execute(f"DELETE FROM filesystems WHERE agent_id = ? AND name NOT IN "
                     f"({','.join('?' * len(names))})", (agent["id"], *names))
        alerts = []
        for fs in filesystems:
            percent = fs_percent(fs)
            level = fs_level(percent, warn, crit)
            conn.execute(
                """INSERT INTO filesystems (agent_id, name, fstype, source, block, disks, total,
                                            used, free, level, reported)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                   ON CONFLICT (agent_id, name) DO UPDATE SET
                       fstype = excluded.fstype, source = excluded.source,
                       block = excluded.block, disks = excluded.disks, total = excluded.total,
                       used = excluded.used, free = excluded.free, level = excluded.level,
                       reported = excluded.reported""",
                (agent["id"], fs["name"], fs["fstype"], fs["source"], fs["block"],
                 json.dumps(fs["disks"]), fs["total"], fs["used"], fs["free"], level, now))
            conn.execute("INSERT INTO fs_samples (agent_id, name, ts, used, total) "
                         "VALUES (?, ?, ?, ?, ?)",
                         (agent["id"], fs["name"], now, fs["used"], fs["total"]))
            before = old.get(fs["name"], "")
            if level == before:
                continue
            where = f"{fs['name']} on {agent['name']}"
            free = f"{human_bytes(fs['free'])} free of {human_bytes(fs['total'])}"
            if level == "crit" or (level == "warn" and not before):
                alerts.append((None, "storage", level,
                               f"{where} is {'almost full' if level == 'crit' else 'filling up'}"
                               f": {percent} % used", f"{free}.",
                               {"storage_high" if level == "crit" else "storage_middle"}))
            elif before:  # fell below the limit it had crossed
                alerts.append((None, "resolved", "ok", f"{where}: {percent} % used",
                               f"Below the {'critical' if before == 'crit' else 'warning'} "
                               f"limit again; {free}.", {"recovery"}))
        return alerts

    def _apply_issues(self, conn, drive, issues: dict) -> list[tuple]:
        old = json.loads(drive["issues"])
        name = drive_name(dict(drive))
        out = []
        if "missing" in old:
            old = {k: v for k, v in old.items() if k != "missing"}
            out.append((drive, "back", "ok", f"{name} is responding again",
                        "The drive is back in its agent's report.", {"recovery"}))
        for t in transitions(old, issues):
            if t["kind"] == "worsened" and "from" in t:
                metric = t["metric"].replace("_", " ")
                title = f"{name}: {metric} {t['from']} → {issues[t['metric']]['value']}"
            elif t["kind"] == "resolved":
                title = f"{name}: resolved ({t['text']})"
            else:
                title = f"{name}: {t['text']}"
            out.append((drive, t["kind"], t["level"], title, _advice(t),
                        {drive_topic(t["kind"], t["level"], t["metric"])}))
        conn.execute("UPDATE drives SET issues = ?, status = ?, summary = ? WHERE id = ?",
                     (json.dumps(issues), status_of(issues), summary_of(issues), drive["id"]))
        return out

    def _alert(self, agent_id: str | None, drive: dict | None, kind: str, level: str,
               title: str, detail: str, topics: set[str] | None = None,
               monitor: dict | None = None, image: dict | None = None,
               heartbeat: dict | None = None) -> None:
        """Records an alert and sends it to the channels that want one of its `topics`
        (see NOTIFY_TOPICS); without topics to every channel. Alerts of the status monitor
        pass `monitor` instead of an agent, those of the Docker image check `image`, those of
        the push checks `heartbeat`."""
        alert_id = self.db.execute(
            "INSERT INTO alerts (ts, agent_id, drive_id, monitor_id, image_id, heartbeat_id, "
            "kind, level, title, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (int(time.time()), agent_id, drive["id"] if drive else None,
             monitor["id"] if monitor else None, image["id"] if image else None,
             heartbeat["id"] if heartbeat else None, kind, level, title, detail)).lastrowid
        if any(x and x.get("muted") for x in (drive, monitor, image, heartbeat)):
            return
        only = self.channels_for(topics)
        if only is not None and not set(only) & set(self.notifier.configured()):
            return  # recorded and shown, but no channel wants it
        # An agent on a compromised host (or a flapping website) must not be able to flood
        # your channels: past the limit, alerts are still recorded and shown, but not sent
        who, ident = ("monitor_id", monitor["id"]) if monitor else \
            ("image_id", image["id"]) if image else \
            ("heartbeat_id", heartbeat["id"]) if heartbeat else ("agent_id", agent_id)
        recent = self.db.one(f"SELECT COUNT(*) AS n FROM alerts WHERE {who} = ? AND ts > ? "
                             "AND channels != 'not sent: limit'",
                             (ident, int(time.time()) - 3600))["n"]
        if recent > NOTIFY_LIMIT_PER_HOUR:
            self.db.execute("UPDATE alerts SET channels = 'not sent: limit' WHERE id = ?",
                            (alert_id,))
            log.warning("More than %d alerts within an hour from one %s; not sending more",
                        NOTIFY_LIMIT_PER_HOUR,
                        "monitor" if monitor else "image" if image else
                        "push check" if heartbeat else "agent")
            return
        if monitor:
            self._monitor_event(alert_id, monitor, kind, level, title, detail, topics, only)
            return
        if image:
            self._image_event(alert_id, image, kind, level, title, detail, topics, only)
            return
        if heartbeat:
            self._push_event(alert_id, heartbeat, kind, level, title, detail, topics, only)
            return
        agent = self.db.one("SELECT name FROM agents WHERE id = ?", (agent_id,))
        host = agent["name"] if agent else "unknown host"
        fields: dict[str, Any] = {"Host": host}
        url = ""
        if drive:
            latest = self.db.one("SELECT temp, power_on_hours FROM samples WHERE drive_id = ? "
                                 "ORDER BY ts DESC LIMIT 1", (drive["id"],))
            fields["Device"] = drive["device"]
            if latest and latest["temp"] is not None and not drive.get("temp_ignored"):
                fields["Temperature"] = f"{latest['temp']} °C"
            if latest and latest["power_on_hours"] is not None:
                fields["Power-on"] = f"{latest['power_on_hours']:,} h"
            if self.cfg.public_url:
                url = f"{self.cfg.public_url}/drive/{drive['id']}"
        serial = drive["serial"] if drive and not drive["serial"].startswith("no-serial:") else ""
        footer = " · ".join(p for p in ("mimamori", host, serial) if p)
        severity = topics_severity(topics)
        label = {"crit": "Failing", "warn": "Watch", "ok": "OK"}.get(level, "Info")
        if kind == "missing":
            label = "Missing"
        elif kind == "agent_offline":
            label = "Offline"
        elif kind in ("updates", "firmware"):
            label = f"Update {severity}"
        elif kind == "storage":
            label = "Almost full" if level == "crit" else "Filling up"
        ev = make_event(kind, level, f"{label} · {title}", detail, fields=fields, footer=footer,
                        url=url, extra={"host": host, "severity": severity,
                                        "topics": sorted(topics or ()), "drive": {
                                            k: drive[k] for k in ("device", "model", "serial")}
                                        if drive else None})

        def done(channels: list[str]) -> None:
            self.db.execute("UPDATE alerts SET channels = ? WHERE id = ?",
                            (", ".join(channels), alert_id))

        self.notifier.send(ev, done, only=only)

    def _monitor_event(self, alert_id: int, monitor: dict, kind: str, level: str, title: str,
                       detail: str, topics: set[str] | None, only: list[str] | None) -> None:
        label = {"monitor_down": "Down", "monitor_up": "Up"}.get(kind) or (
            "Renewed" if level == "ok" else "Certificate")
        target = monitor_target(monitor)
        ev = make_event(
            kind, level, f"{label} · {title}", detail,
            fields={"Check": MONITOR_KINDS.get(monitor["kind"], monitor["kind"]),
                    "Target": target},
            footer="mimamori · status monitor",
            url=f"{self.cfg.public_url}/status/{monitor['id']}" if self.cfg.public_url else "",
            extra={"host": "", "severity": topics_severity(topics),
                   "topics": sorted(topics or ()), "drive": None,
                   "monitor": {"name": monitor["name"], "kind": monitor["kind"],
                               "target": target}})

        def done(channels: list[str]) -> None:
            self.db.execute("UPDATE alerts SET channels = ? WHERE id = ?",
                            (", ".join(channels), alert_id))

        self.notifier.send(ev, done, only=only)

    def _image_event(self, alert_id: int, image: dict, kind: str, level: str, title: str,
                     detail: str, topics: set[str] | None, only: list[str] | None) -> None:
        fields = {"Image": image_display(image["image"]), "Running": image["version"]}
        if image["location"]:
            fields["Where"] = image["location"]
        ev = make_event(
            kind, level, f"Update · {title}", detail, fields=fields,
            footer="mimamori · Docker images",
            url=f"{self.cfg.public_url}/docker#image-{image['id']}" if self.cfg.public_url else "",
            extra={"host": "", "severity": "", "topics": sorted(topics or ()), "drive": None,
                   "image": {"name": image["name"], "image": image_display(image["image"]),
                             "version": image["version"], "track": image["track"],
                             "latest": image["latest"]}})

        def done(channels: list[str]) -> None:
            self.db.execute("UPDATE alerts SET channels = ? WHERE id = ?",
                            (", ".join(channels), alert_id))

        self.notifier.send(ev, done, only=only)

    def _push_event(self, alert_id: int, hb: dict, kind: str, level: str, title: str,
                    detail: str, topics: set[str] | None, only: list[str] | None) -> None:
        label = {"push_fail": "Failed", "push_late": "Overdue"}.get(kind, "OK")
        fields = {"Expected": f"every {PUSH_INTERVALS.get(hb['interval'], human_duration(hb['interval']))}"}
        if hb["last_success"]:
            fields["Last success"] = dt.datetime.fromtimestamp(
                hb["last_success"], self.tz).strftime("%d %b %Y %H:%M")
        ev = make_event(
            kind, level, f"{label} · {title}", detail, fields=fields,
            footer="mimamori · backups and jobs",
            url=f"{self.cfg.public_url}/status/push/{hb['id']}" if self.cfg.public_url else "",
            extra={"host": "", "severity": topics_severity(topics),
                   "topics": sorted(topics or ()), "drive": None,
                   "heartbeat": {"name": hb["name"], "interval": hb["interval"],
                                 "last_success": hb["last_success"]}})

        def done(channels: list[str]) -> None:
            self.db.execute("UPDATE alerts SET channels = ? WHERE id = ?",
                            (", ".join(channels), alert_id))

        self.notifier.send(ev, done, only=only)

    # push checks ----------------------------------------------------------
    def record_push(self, heartbeat_id: int, kind: str, message: str,
                    now: int | None = None) -> bool:
        """Stores one ping and alerts on a failure, or when a run succeeds after a failure or
        a missed deadline. False when the check got too many pings within the hour."""
        now = now or int(time.time())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM heartbeats WHERE id = ?",
                               (heartbeat_id,)).fetchone()
            if row is None:
                return False
            hb = dict(row)
            recent = conn.execute("SELECT COUNT(*) AS n FROM heartbeat_pings WHERE "
                                  "heartbeat_id = ? AND ts > ?",
                                  (heartbeat_id, now - 3600)).fetchone()["n"]
            if recent >= PUSH_PER_HOUR:
                return False
            conn.execute("INSERT INTO heartbeat_pings (heartbeat_id, ts, kind, message) "
                         "VALUES (?, ?, ?, ?)", (heartbeat_id, now, kind, message))
            status = hb["status"]
            if hb["paused"] or kind == "log":
                conn.execute("UPDATE heartbeats SET last_ping = ? WHERE id = ?", (now, heartbeat_id))
                return True
            if kind == "start":
                conn.execute("UPDATE heartbeats SET last_ping = ?, running = ? WHERE id = ?",
                             (now, now, heartbeat_id))
                return True
            status = "up" if kind == "success" else "failed"
            conn.execute(
                "UPDATE heartbeats SET last_ping = ?, running = NULL, status = ?, "
                "last_change = CASE WHEN status != ? THEN ? ELSE last_change END, "
                "last_success = CASE WHEN ? = 'up' THEN ? ELSE last_success END, "
                "last_message = ? WHERE id = ?",
                (now, status, status, now, status, now, message, heartbeat_id))
        took = f" after {human_duration(now - hb['running'])}" if hb["running"] else ""
        note = f" It reported: {message[:300]}" if message else ""
        if status == "failed":
            self._alert(None, None, "push_fail", "crit", f"{hb['name']} failed",
                        f"The run{took} reported a failure.{note}", topics={"push_high"},
                        heartbeat=hb)
        elif hb["status"] in ("late", "failed"):
            what = "failed" if hb["status"] == "failed" else "was overdue"
            self._alert(None, None, "push_ok", "ok", f"{hb['name']} ran fine again",
                        f"It {what} since {self.clock(hb['last_change'] or now)}; "
                        f"this run{took} succeeded.", topics={"push_ok"}, heartbeat=hb)
        return True

    def check_heartbeats(self, now: int | None = None) -> None:
        """Alerts once for every check whose success did not come in time."""
        now = now or int(time.time())
        for row in self.db.all("SELECT * FROM heartbeats WHERE paused = 0 AND "
                               "status IN ('new', 'up')"):
            hb = dict(row)
            if now <= push_deadline(hb):
                continue
            changed = self.db.execute(
                "UPDATE heartbeats SET status = 'late', last_change = ? WHERE id = ? AND "
                "status = ?", (now, hb["id"], hb["status"])).rowcount == 1
            if not changed:
                continue  # a ping came in meanwhile
            every = PUSH_INTERVALS.get(hb["interval"], human_duration(hb["interval"]))
            last = (f"The last success was {human_duration(now - hb['last_success'])} ago"
                    if hb["last_success"] else "It has not reported a success yet")
            running = (f"; a run started {human_duration(now - hb['running'])} ago and has "
                       "not ended" if hb["running"] else "")
            self._alert(None, None, "push_late", "crit", f"{hb['name']} is overdue",
                        f"Expected every {every}. {last}{running}. Check that the job runs "
                        "and can reach mimamori.", topics={"push_high"}, heartbeat=hb)

    # Docker images --------------------------------------------------------
    def _docker_loop(self) -> None:
        while not self._stop.wait(30):
            try:
                self.check_due_images()
            except Exception:  # keep the thread alive
                log.exception("Docker image check failed")

    def check_due_images(self) -> None:
        """New images, those you asked to check, and the others every docker_check_hours
        (once a day at docker_check_time, if set)."""
        hours = int(self.setting("docker_check_hours"))
        sql, params = "SELECT id FROM images WHERE checked IS NULL", ()
        slot = self.last_daily_slot("docker_check_time") if hours == 24 else None
        if slot is not None:
            sql, params = sql + " OR checked < ?", (int(slot.timestamp()),)
        elif hours:
            sql, params = sql + " OR checked < ?", (int(time.time()) - hours * 3600,)
        for row in self.db.all(sql, params):
            self.check_image_soon(row["id"])

    def check_image_soon(self, image_id: int) -> None:
        """Checks an image on the worker threads, unless it is being checked already."""
        with self._image_lock:
            if image_id in self._image_running:
                return
            self._image_running.add(image_id)
        self._image_pool.submit(self._image_job, image_id)

    def image_checking(self, image_id: int) -> bool:
        with self._image_lock:
            return image_id in self._image_running

    def _image_job(self, image_id: int) -> None:
        try:
            row = self.db.one("SELECT * FROM images WHERE id = ?", (image_id,))
            if row is not None:
                self.record_image(dict(row), fetch_image_state(dict(row)))
        except Exception:
            log.exception("Docker image check failed")
        finally:
            with self._image_lock:
                self._image_running.discard(image_id)

    def record_image(self, checked: dict, result: dict, now: int | None = None) -> None:
        """Stores what the registry said about the image as it was when the check began
        (`checked`), and alerts once for each newer version (or new image of a followed tag)."""
        now = now or int(time.time())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM images WHERE id = ?", (checked["id"],)).fetchone()
            if row is None or any(row[k] != checked[k] for k in ("image", "version", "track")):
                return  # removed, edited or confirmed meanwhile; a new check follows
            img = dict(row)
            if "error" in result:
                conn.execute("UPDATE images SET error = ?, checked = ? WHERE id = ?",
                             (result["error"], now, img["id"]))
                return
            error = ""
            if img["track"] == "digest":
                # The first check takes the image the tag points to now as the one you run
                digest = img["digest"] or result["digest"]
                latest = "" if result["digest"] == digest else result["digest"]
                newer: list[str] = [latest] if latest else []
            else:
                tags = result["tags"]
                newer = newer_versions(img["version"], tags, img["track"])
                latest = newer[0] if newer else ""
                digest = ""
                if img["version"] not in tags:
                    error = (f"{img['version']} is not among the tags of this image. Check the "
                             "version you run (e.g. 1.2.3 or v1.2.3).")
            conn.execute(
                "UPDATE images SET digest = ?, latest = ?, newer = ?, error = ?, checked = ?, "
                "found = CASE WHEN ? = '' THEN NULL WHEN latest != ? OR found IS NULL THEN ? "
                "ELSE found END WHERE id = ?",
                (digest, latest, json.dumps(newer), error, now, latest, latest, now, img["id"]))
        if not latest or latest == img["latest"] or error:
            return
        name = img["name"]
        if img["track"] == "digest":
            title = f"{name}: :{img['version']} points to a new image"
            what = f"The tag {img['version']} of {image_display(img['image'])} was updated."
        else:
            title = f"{name}: {latest} is available (you run {img['version']})"
            what = (f"{len(newer)} newer version{'s' if len(newer) != 1 else ''} of "
                    f"{image_display(img['image'])}")
            what += f": {', '.join(newer[:5])}{' …' if len(newer) > 5 else ''}."                 if len(newer) > 1 else "."
        where = f" in {img['location']}" if img["location"] else ""
        self._alert(None, None, "docker", "warn", title,
                    f"{what} Update it by hand{where} (e.g. docker compose pull, then docker "
                    "compose up -d), then confirm it on the Docker page.",
                    topics={"docker"}, image=img)

    def confirm_image(self, image_id: int, version: str) -> bool:
        """You updated: the new version (or, for a followed tag, its new image) is the one
        you run now. False if `version` is not one of the newer ones found."""
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM images WHERE id = ?", (image_id,)).fetchone()
            if row is None or not row["latest"]:
                return False
            img = dict(row)
            if img["track"] == "digest":
                conn.execute("UPDATE images SET digest = latest, latest = '', newer = '[]', "
                             "found = NULL, error = '' WHERE id = ?", (image_id,))
                return True
            newer = json.loads(img["newer"])
            if version not in newer:
                return False
            rest = newer_versions(version, newer, img["track"])
            conn.execute("UPDATE images SET version = ?, latest = ?, newer = ?, error = '', "
                         "found = CASE WHEN ? = '' THEN NULL ELSE found END WHERE id = ?",
                         (version, rest[0] if rest else "", json.dumps(rest),
                          rest[0] if rest else "", image_id))
        return True

    # status monitor -------------------------------------------------------
    def _status_loop(self) -> None:
        while not self._stop.wait(5):
            try:
                self.run_due_monitors()
            except Exception:  # keep the thread alive
                log.exception("Status monitor failed")

    def run_due_monitors(self) -> None:
        for row in self.db.all("SELECT id FROM monitors WHERE paused = 0 AND "
                               "(last_check IS NULL OR last_check + interval <= ?)",
                               (int(time.time()),)):
            self.check_monitor_soon(row["id"])

    def check_monitor_soon(self, monitor_id: int) -> None:
        """Checks a monitor on the worker threads, unless it is being checked already."""
        with self._monitor_lock:
            if monitor_id in self._monitor_running:
                return
            self._monitor_running.add(monitor_id)
        self._monitor_pool.submit(self._monitor_job, monitor_id)

    def _monitor_job(self, monitor_id: int) -> None:
        try:
            self.check_monitor(monitor_id)
        except Exception:
            log.exception("Status check failed")
        finally:
            with self._monitor_lock:
                self._monitor_running.discard(monitor_id)

    def check_monitor(self, monitor_id: int) -> dict | None:
        row = self.db.one("SELECT * FROM monitors WHERE id = ?", (monitor_id,))
        if row is None:
            return None
        result = run_probe(dict(row))
        self.record_probe(monitor_id, result)
        return result

    def record_probe(self, monitor_id: int, result: dict, now: int | None = None) -> None:
        """Stores one check and alerts when the monitor went down, came back up, or its
        certificate started to expire soon or was renewed."""
        now = now or int(time.time())
        with self.db.transaction() as conn:
            row = conn.execute("SELECT * FROM monitors WHERE id = ?", (monitor_id,)).fetchone()
            if row is None:  # removed while it was being checked
                return
            m = dict(row)
            if result["ok"]:
                fails, status = 0, "up"
            else:  # down only after `failures` failed checks in a row
                fails = m["fail_count"] + 1
                status = "down" if fails >= m["failures"] else m["status"]
            expires, tls_level = m["tls_expires"], m["tls_level"]
            if result["tls_expires"] is not None:
                expires = result["tls_expires"]
                tls_level = "warn" if expires - now < m["tls_warn_days"] * DAY else ""
            elif result["ok"]:  # up without a certificate check: nothing to warn about
                expires, tls_level = None, ""
            conn.execute(
                "UPDATE monitors SET status = ?, fail_count = ?, last_check = ?, "
                "last_change = CASE WHEN status != ? THEN ? ELSE last_change END, "
                "last_ms = ?, last_code = ?, last_error = ?, tls_expires = ?, tls_level = ? "
                "WHERE id = ?",
                (status, fails, now, status, now, result["ms"], result["code"],
                 result["error"], expires, tls_level, monitor_id))
            conn.execute("INSERT INTO monitor_samples (monitor_id, ts, ok, ms) VALUES (?, ?, ?, ?)",
                         (monitor_id, now, 1 if result["ok"] else 0, result["ms"]))
        name = m["name"]
        alerts = []
        if status != m["status"] and status == "down":
            alerts.append(("monitor_down", "crit", f"{name} is down",
                           f"{result['error'] or 'No answer'} ({fails} failed check"
                           f"{'s' if fails != 1 else ''} in a row).", {"monitor_high"}))
        elif status != m["status"] and m["status"] == "down":
            down = f"Down for {human_duration(now - m['last_change'])}; " \
                if m["last_change"] else ""
            alerts.append(("monitor_up", "ok", f"{name} is back up",
                           f"{down}answered in {result['ms']} ms.", {"monitor_ok"}))
        if tls_level != m["tls_level"] and result["tls_expires"] is not None:
            until = dt.datetime.fromtimestamp(expires, self.tz).strftime("%d %b %Y")
            if tls_level == "warn":
                days = max(0, (expires - now) // DAY)
                alerts.append(("monitor_tls", "warn", f"The certificate of {name} expires in "
                               f"{days} day{'s' if days != 1 else ''}",
                               f"Valid until {until}. Renew it before then, or visitors get "
                               "a warning.", {"monitor_middle"}))
            else:
                alerts.append(("monitor_tls", "ok", f"The certificate of {name} was renewed",
                               f"Valid until {until}.", {"monitor_ok"}))
        for kind, level, title, detail, topics in alerts:
            self._alert(None, None, kind, level, title, detail, topics=topics, monitor=m)

    # drives ---------------------------------------------------------------
    def reevaluate(self, drive_id: int) -> None:
        """Recompute a drive's status after its thresholds changed (no alerts)."""
        with self.db.transaction() as conn:
            drive = conn.execute("SELECT * FROM drives WHERE id = ?", (drive_id,)).fetchone()
            latest = conn.execute("SELECT * FROM samples WHERE drive_id = ? ORDER BY ts DESC, "
                                  "id DESC LIMIT 1", (drive_id,)).fetchone()
            if not drive or not latest:
                return
            window = int(self.setting("growth_window_days")) * DAY
            baseline = _baseline(conn, drive_id, latest["id"], latest["ts"] - window)
            issues = find_issues(dict(latest), dict(baseline) if baseline else None,
                                 drive["kind"], self.thresholds_for(dict(drive)),
                                 temp=not drive["temp_ignored"])
            old = json.loads(drive["issues"])
            if "missing" in old:
                issues["missing"] = old["missing"]
                status, summary = "missing", old["missing"]["text"]
            else:
                status, summary = status_of(issues), summary_of(issues)
            conn.execute("UPDATE drives SET issues = ?, status = ?, summary = ? WHERE id = ?",
                         (json.dumps(issues), status, summary, drive_id))

    def reevaluate_all(self) -> None:
        for row in self.db.all("SELECT id FROM drives"):
            self.reevaluate(row["id"])

    # periodic jobs --------------------------------------------------------
    def start(self) -> None:
        self.recheck_after_server_update()
        threading.Thread(target=self._loop, name="scheduler", daemon=True).start()
        # On its own thread: a check can take minutes and must not delay the offline alerts
        threading.Thread(target=self._updates_loop, name="updates", daemon=True).start()
        threading.Thread(target=self._status_loop, name="status", daemon=True).start()
        threading.Thread(target=self._docker_loop, name="docker", daemon=True).start()

    def _updates_loop(self) -> None:
        while not self._stop.wait(60):
            try:
                self.check_due_updates()
            except Exception:  # keep the thread alive
                log.exception("Update check failed")

    # missing updates ------------------------------------------------------
    def recheck_after_server_update(self) -> None:
        """A new server version may judge the same packages differently: check all hosts
        again right away instead of showing the old result for up to UPDATE_CHECK_SECONDS."""
        if self.db.get_setting("server_version") == VERSION:
            return
        with self.db.transaction() as conn:
            conn.execute("UPDATE hosts SET checked = NULL")
            conn.execute("INSERT INTO settings (key, value) VALUES ('server_version', ?) "
                         "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                         (json.dumps(VERSION),))

    def last_daily_slot(self, key: str, now: dt.datetime | None = None) -> dt.datetime | None:
        """The latest time a daily check was due, by the "HH:MM" in this setting, or None when
        no time is set."""
        t = str(self.setting(key) or "")
        if not t:
            return None
        now = now or dt.datetime.now(self.tz)
        hour, minute = (int(x) for x in t.split(":"))
        slot = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        return slot - dt.timedelta(days=1) if slot > now else slot

    def next_update_check(self, host: sqlite3.Row | None) -> int | None:
        """When this host is checked next."""
        if host is None or not host["checked"]:
            return None
        slot = self.last_daily_slot("updates_check_time")
        if slot is None or host["error"] or host["checked"] < slot.timestamp():
            # Every 12 hours, or the retry an hour after a failed check
            return host["checked"] + UPDATE_CHECK_SECONDS
        return int((slot + dt.timedelta(days=1)).timestamp())

    def check_due_updates(self) -> None:
        if not self.setting("updates_check_enabled"):
            return
        now = int(time.time())
        slot = self.last_daily_slot("updates_check_time")
        if slot is None:
            sql, params = "checked < ?", (now - UPDATE_CHECK_SECONDS,)
        else:
            # Once after each daily time. A failed check stores a checked time 11 hours back
            # (see _check_updates), so it is tried again an hour later, whatever the time.
            sql, params = ("(error = '' AND checked < ?) OR (error != '' AND checked < ?)",
                           (int(slot.timestamp()), now - UPDATE_CHECK_SECONDS))
        for row in self.db.all(f"SELECT agent_id FROM hosts WHERE checked IS NULL OR ({sql})",
                               params):
            self.check_updates(row["agent_id"])

    def update_progress(self, agent_id: str) -> int | None:
        """Percent done of this host's update check, or None when none is running."""
        with self._progress_lock:
            return self._progress.get(agent_id)

    def _set_progress(self, agent_id: str, percent: int | None) -> None:
        with self._progress_lock:
            if percent is None:
                self._progress.pop(agent_id, None)
            else:  # 100 only once the result is stored
                self._progress[agent_id] = max(0, min(99, percent))

    def _vuln_records(self, ids: dict[str, str],
                      progress: Callable[[int, int], None] | None = None) -> dict[str, dict]:
        """The reduced OSV records for these ids, fetched only when new or modified.
        progress(done, total) is called after each fetched record."""
        cached: dict[str, sqlite3.Row] = {}
        keys = list(ids)
        for start in range(0, len(keys), 500):
            chunk = keys[start:start + 500]
            for r in self.db.all(f"SELECT * FROM vulns WHERE id IN ({','.join('?' * len(chunk))})",
                                 tuple(chunk)):
                cached[r["id"]] = r
        out = {vid: json.loads(r["data"]) for vid, r in cached.items() if r["modified"] == ids[vid]}
        stale = [vid for vid in keys if vid not in out]

        def fetch(vid: str) -> dict | None:
            try:
                return reduce_vuln(_osv(f"vulns/{urllib.parse.quote(vid, safe='')}"))
            except urllib.error.HTTPError as exc:
                if exc.code == 404:  # withdrawn meanwhile
                    return None
                raise

        pool = ThreadPoolExecutor(OSV_WORKERS)
        try:
            # Stored one by one, so an interrupted first check resumes where it stopped
            for done, (vid, rec) in enumerate(zip(stale, pool.map(fetch, stale)), 1):
                if progress:
                    progress(done, len(stale))
                if rec is None:
                    continue
                out[vid] = rec
                self.db.execute("INSERT INTO vulns (id, modified, data, fetched) VALUES (?, ?, ?, ?) "
                                "ON CONFLICT (id) DO UPDATE SET modified = excluded.modified, "
                                "data = excluded.data, fetched = excluded.fetched",
                                (vid, ids[vid], json.dumps(rec), int(time.time())))
        finally:
            pool.shutdown(cancel_futures=True)  # after an error, do not fetch the rest
        return out

    def check_updates(self, agent_id: str) -> None:
        """Compares a host's packages with OSV and stores what is missing; alerts on new finds."""
        self._set_progress(agent_id, 0)
        try:
            self._check_updates(agent_id)
        finally:
            self._set_progress(agent_id, None)

    def _check_updates(self, agent_id: str) -> None:
        row = self.db.one("SELECT h.*, a.name FROM hosts h JOIN agents a ON a.id = h.agent_id "
                          "WHERE h.agent_id = ?", (agent_id,))
        if row is None:
            return
        now = int(time.time())
        info, packages = json.loads(row["os_info"]), json.loads(row["packages"])
        ecosystem = info.get("ecosystem", "")

        def store(updates: list, unfixed: int, error: str, checked: int) -> bool:
            # Only if the package list is still the one that was checked
            return self.db.execute(
                "UPDATE hosts SET updates = ?, unfixed = ?, error = ?, checked = ? "
                "WHERE agent_id = ? AND packages_hash = ?",
                (json.dumps(updates), unfixed, error, checked, agent_id,
                 row["packages_hash"])).rowcount == 1

        if not packages or not ecosystem:
            store([], 0, "" if not packages else "The vulnerability database does not cover this "
                  "system yet. Debian, Ubuntu and Alpine are supported.", now)
            return
        sources = sorted({(p["source"], p["source_version"]) for p in current_packages(packages)})
        try:
            # The query is quick (a few requests); fetching the records is the long part
            found = osv_query(ecosystem, sources, lambda done, total: self._set_progress(
                agent_id, 10 * done // total))
            ids = {vid: mod for vulns in found.values() for vid, mod in vulns.items()
                   if not vid.startswith(GROUPED_ADVISORIES)}
            if len(ids) > MAX_VULNS:
                raise RuntimeError("too many results")
            records = self._vuln_records(ids, lambda done, total: self._set_progress(
                agent_id, 10 + 89 * done // total))
        except (urllib.error.URLError, OSError, RuntimeError, ValueError) as exc:
            reason = str(getattr(exc, "reason", "") or getattr(exc, "code", "") or exc)[:120] \
                or type(exc).__name__
            log.warning("Update check for %s failed: %s", row["name"], reason)
            store(json.loads(row["updates"]), row["unfixed"],
                  f"The vulnerability database could not be reached ({reason}). "
                  "The next try is in an hour.", now - UPDATE_CHECK_SECONDS + UPDATE_RETRY_SECONDS)
            return

        binaries: dict[tuple[str, str], list[str]] = defaultdict(list)
        for p in packages:
            binaries[(p["source"], p["source_version"])].append(p["name"])
        order = cmp_to_key(version_compare)
        updates, unfixed = [], 0
        for (src, installed), vulns in found.items():
            entry: dict[str, Any] | None = None
            for vid in sorted(vulns):
                rec = records.get(vid)
                if rec is None:
                    continue
                fixes = [f for f in rec["fixed"].get(f"{ecosystem}|{src}", [])
                         if version_compare(f, installed) > 0]
                if not fixes:
                    unfixed += 1  # known, but no update exists yet
                    continue
                fix = min(fixes, key=order)
                if entry is None:
                    entry = {"package": src, "installed": installed, "fixed": fix, "level": "low",
                             "binaries": sorted(set(binaries[(src, installed)]))[:20], "vulns": []}
                entry["fixed"] = max(entry["fixed"], fix, key=order)  # the one that fixes all
                entry["level"] = max(entry["level"], rec["level"], key=SEVERITIES.index)
                entry["vulns"].append({"id": vid, "cves": rec["cves"], "level": rec["level"],
                                       "rating": rec["rating"], "summary": rec["summary"]})
            if entry:
                entry["vulns"].sort(key=lambda v: -SEVERITIES.index(v["level"]))
                updates.append(entry)
        updates.sort(key=lambda u: (-SEVERITIES.index(u["level"]), u["package"]))
        if not store(updates, unfixed, "", now):
            return  # a new package list came in meanwhile; it is checked next

        known = {(u["package"], v["id"]) for u in json.loads(row["updates"]) for v in u["vulns"]}
        new = [u for u in updates if any((u["package"], v["id"]) not in known for v in u["vulns"])]
        if not new:
            return
        levels = {u["level"] for u in new}
        top = max(levels, key=SEVERITIES.index)
        n = len(new)
        listed = ", ".join(f"{u['package']} {u['installed']} → {u['fixed']} ({u['level']})"
                           for u in new[:15]) + (f" and {n - 15} more" if n > 15 else "")
        self._alert(agent_id, None, "updates", SEVERITY_LEVEL[top],
                    f"{row['name']}: {n} package{'s' if n != 1 else ''} with missing security "
                    f"update{'s' if n != 1 else ''}",
                    f"{listed}. Install the updates on the host (for example apt upgrade).",
                    topics={f"updates_{lvl}" for lvl in levels})

    def request_update_check(self, agent_id: str) -> None:
        self.db.execute("UPDATE hosts SET checked = NULL WHERE agent_id = ?", (agent_id,))

    def _loop(self) -> None:
        last_retention = 0.0
        while not self._stop.wait(30):
            try:
                self.check_offline()
                self.check_heartbeats()
                if time.time() - last_retention > 6 * 3600:
                    self.retention()
                    last_retention = time.time()
                self.maybe_send_report()
            except Exception:  # keep the scheduler alive
                log.exception("Scheduled job failed")

    def check_offline(self) -> None:
        limit = int(time.time()) - int(self.setting("agent_offline_minutes")) * 60
        for agent in self.db.all("SELECT * FROM agents WHERE offline_alerted = 0 "
                                 "AND last_seen IS NOT NULL AND last_seen < ?", (limit,)):
            self.db.execute("UPDATE agents SET offline_alerted = 1 WHERE id = ?", (agent["id"],))
            self._alert(agent["id"], None, "agent_offline", "crit",
                        f"{agent['name']} stopped reporting",
                        f"No heartbeat since {self.clock(agent['last_seen'])}. "
                        "Its drives are not being checked.", topics={"agent"})

    def retention(self) -> None:
        now = int(time.time())
        cutoff = now - self.cfg.retention_days * DAY
        with self.db.transaction() as conn:
            conn.execute("DELETE FROM samples WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM alerts WHERE ts < ?", (cutoff,))
            conn.execute("DELETE FROM fs_samples WHERE ts < ?", (cutoff,))
            # One row per check adds up quickly: older checks are summed up per hour, and
            # the status monitor keeps 90 days
            rollup_monitor_samples(conn, now)
            keep = max(cutoff, now - MONITOR_SAMPLE_DAYS * DAY)
            conn.execute("DELETE FROM monitor_samples WHERE ts < ?", (keep,))
            conn.execute("DELETE FROM monitor_hours WHERE hour < ?", (keep,))
            conn.execute("DELETE FROM heartbeat_pings WHERE ts < ?",
                         (max(cutoff, now - PUSH_HISTORY_DAYS * DAY),))
            # The full attribute tables are only needed for recent history
            conn.execute("UPDATE samples SET attrs = NULL WHERE ts < ? AND attrs IS NOT NULL",
                         (now - 35 * DAY,))
            # Cached vulnerability records are fetched again when needed
            conn.execute("DELETE FROM vulns WHERE fetched < ?", (now - 180 * DAY,))

    def next_report_time(self, after: dt.datetime | None = None) -> dt.datetime:
        now = after or dt.datetime.now(self.tz)
        hour, minute = (int(x) for x in str(self.setting("report_time")).split(":"))
        candidate = now.replace(hour=hour, minute=minute, second=0, microsecond=0)
        candidate += dt.timedelta(days=(int(self.setting("report_weekday")) - now.weekday()) % 7)
        if candidate <= now:
            candidate += dt.timedelta(days=7)
        return candidate

    def maybe_send_report(self) -> None:
        if not self.setting("report_enabled"):
            return
        now = dt.datetime.now(self.tz)
        last_due = self.next_report_time(now) - dt.timedelta(days=7)
        last_sent = int(self.setting("report_last_sent"))
        if last_sent >= last_due.timestamp():
            return
        if last_sent == 0 or now - last_due > dt.timedelta(hours=12):
            # First start, or the server was down at that time: no stale report
            self.db.set_setting("report_last_sent", int(now.timestamp()))
            return
        self.send_report()

    def send_report(self) -> None:
        self.db.set_setting("report_last_sent", int(time.time()))
        self.db.set_setting("report_delivered", int(time.time()))
        self.notifier.send(report_event(build_report(self), self.cfg.public_url),
                           only=self.channels_for({"report"}))

    def report_channels(self) -> list[str]:
        """The configured channels that get the weekly report."""
        return [c for c in self.notifier.configured() if c in self.channels_for({"report"})]


# ============================================================================
# Weekly report
# ============================================================================

STATUS_ORDER = {"failing": 0, "missing": 1, "watch": 2, "healthy": 3}


def build_report(monitor: Monitor) -> dict:
    since = int(time.time()) - 7 * DAY
    drives = [dict(r) for r in monitor.db.all(
        "SELECT d.*, a.name AS host, "
        "(SELECT temp FROM samples s WHERE s.drive_id = d.id ORDER BY ts DESC LIMIT 1) AS temp, "
        "(SELECT MAX(temp) FROM samples s WHERE s.drive_id = d.id AND ts >= ?) AS max_temp "
        "FROM drives d JOIN agents a ON a.id = d.agent_id", (since,))]
    for d in drives:
        if d["temp_ignored"]:  # faulty sensor: its readings mean nothing
            d["temp"] = d["max_temp"] = None
    drives.sort(key=lambda d: (STATUS_ORDER.get(d["status"], 9), d["host"], d["device"]))
    alerts = [dict(r) for r in monitor.db.all(
        "SELECT al.*, a.name AS host FROM alerts al LEFT JOIN agents a ON a.id = al.agent_id "
        "WHERE al.ts >= ? ORDER BY al.ts DESC", (since,))]
    attention = [d for d in drives if d["status"] != "healthy"]
    # One ranking for everything, like the overview: drives, security updates, firmware
    levels = [drive_rank(d["status"], json.loads(d["issues"])) for d in attention]
    updates = []
    for h in monitor.db.all("SELECT a.name, h.updates FROM hosts h JOIN agents a "
                            "ON a.id = h.agent_id ORDER BY a.name COLLATE NOCASE"):
        found = json.loads(h["updates"])
        levels += [u["level"] for u in found]
        if found:
            counts = ", ".join(f"{n} {SEVERITY_NAMES[lvl]}" for lvl in reversed(SEVERITIES)
                               if (n := sum(1 for u in found if u["level"] == lvl)))
            updates.append(f"{h['name']}: {len(found)} missing security "
                           f"update{'s' if len(found) != 1 else ''} ({counts})")
    for d in drives:
        fw = json.loads(d["firmware_issue"])
        if fw:
            levels.append(fw["level"])
            updates.append(f"{d['model']} {d['device']} on {d['host']}: firmware update "
                           f"recommended ({SEVERITY_NAMES[fw['level']]})")
    warn, crit = int(monitor.setting("fs_warn_percent")), int(monitor.setting("fs_crit_percent"))
    names = {r["id"]: r["name"] for r in monitor.db.all("SELECT id, name FROM agents")}
    storage = []
    for agent_id, filesystems in load_filesystems(monitor.db, warn, crit).items():
        for fs in filesystems:
            if fs["level"]:
                levels.append("high" if fs["level"] == "crit" else "middle")
                storage.append(f"{fs['name']} on {names.get(agent_id, '')}: {fs['percent']} % "
                               f"used, {human_bytes(fs['free'])} free")
    monitors = []
    now = int(time.time())
    week = monitor_uptime(monitor.db, since)
    for row in monitor.db.all("SELECT * FROM monitors WHERE paused = 0 "
                              "ORDER BY name COLLATE NOCASE"):
        m = dict(row, uptime=week.get(row["id"]))
        up = f" ({m['uptime'] * 100:.2f} % up this week)" if m["uptime"] is not None else ""
        if m["status"] == "down":
            levels.append("high")
            monitors.append(f"{m['name']} is down: {m['last_error'] or 'no answer'}{up}")
        elif m["tls_level"] and m["tls_expires"]:
            levels.append("middle")
            days = max(0, (m["tls_expires"] - now) // DAY)
            monitors.append(f"The certificate of {m['name']} expires in {days} "
                            f"day{'s' if days != 1 else ''}{up}")
        elif m["uptime"] is not None and m["uptime"] < 1:
            monitors.append(f"{m['name']}: {m['uptime'] * 100:.2f} % up this week")
    worst = worst_rank(levels)
    if not drives and not levels and not monitors:
        headline = "No drives reported yet."
    elif worst is None:
        headline = "The pond is calm. Every drive is healthy, no update is missing."
    else:
        n = len(levels)
        headline = f"{POND[worst]} {n} thing{'s' if n != 1 else ''} need{'s' if n == 1 else ''} attention."
    return {
        "updates": updates, "storage": storage, "monitors": monitors, "worst": worst,
        "generated": int(time.time()), "since": since, "drives": drives, "alerts": alerts,
        "counts": {s: sum(1 for d in drives if d["status"] == s) for s in STATUS_ORDER},
        "warmest": max((d for d in drives if d["max_temp"] is not None),
                       key=lambda d: d["max_temp"], default=None),
        "attention": attention, "headline": headline,
    }


def report_event(data: dict, public_url: str) -> dict:
    lines = [f"{d['status'].upper()} · {d['model']} {d['device']} on {d['host']}: "
             f"{d['summary'] or 'see details'}" for d in data["attention"]]
    lines += data["updates"] + data.get("storage", []) + data.get("monitors", [])
    lines = lines or ["Nothing needs your attention."]
    lines.append(f"{len(data['alerts'])} alert(s) this week.")
    c = data["counts"]
    fields = {"Healthy": c["healthy"], "Watch": c["watch"], "Failing": c["failing"],
              "Missing": c["missing"]}
    if data["warmest"]:
        w = data["warmest"]
        fields["Warmest this week"] = f"{w['max_temp']} °C · {w['model']} on {w['host']}"
    level = "crit" if c["failing"] or c["missing"] else \
        "warn" if c["watch"] or data["worst"] in ("high", "middle") else "ok"
    ev = make_event("report", level, f"Weekly report · {data['headline']}", "\n".join(lines),
                    fields=fields, url=f"{public_url}/report" if public_url else "")
    ev["html"] = _report_html(data, level)
    return ev


def _report_html(data: dict, level: str) -> str:
    e = html.escape
    colors = {"failing": "#EE6A5F", "watch": "#E9B949", "missing": "#98A6BA", "healthy": "#4CC38A"}
    rows = "".join(
        "<tr>"
        f'<td style="color:{colors.get(d["status"], "#98A6BA")};padding:4px 12px 4px 0">{e(d["status"])}</td>'
        f'<td style="color:#EDF1F6;padding:4px 12px 4px 0">{e(d["model"])} '
        f'<span style="color:#98A6BA">{e(d["device"])}</span></td>'
        f'<td style="color:#98A6BA;padding:4px 12px 4px 0">{e(d["host"])}</td>'
        f'<td style="color:#EDF1F6">{"" if d["temp"] is None else e(str(d["temp"])) + " °C"}</td>'
        "</tr>" for d in data["drives"])
    alerts = "".join(f'<li style="color:#C9D2DE">{e(a["title"])}</li>'
                     for a in data["alerts"][:20]) or \
        '<li style="color:#98A6BA">No alerts this week.</li>'
    updates = "".join(f'<li style="color:#C9D2DE">{e(u)}</li>' for u in data["updates"][:30])
    updates = ('<h3 style="color:#EDF1F6;margin:20px 0 8px">Missing updates</h3>'
               f'<ul style="padding-left:18px;font-size:14px">{updates}</ul>') if updates else ""
    storage = "".join(f'<li style="color:#C9D2DE">{e(u)}</li>' for u in data.get("storage", [])[:30])
    updates += ('<h3 style="color:#EDF1F6;margin:20px 0 8px">Disk space</h3>'
                f'<ul style="padding-left:18px;font-size:14px">{storage}</ul>') if storage else ""
    status = "".join(f'<li style="color:#C9D2DE">{e(u)}</li>' for u in data.get("monitors", [])[:30])
    updates += ('<h3 style="color:#EDF1F6;margin:20px 0 8px">Status monitor</h3>'
                f'<ul style="padding-left:18px;font-size:14px">{status}</ul>') if status else ""
    return ('<div style="background:#0B1220;padding:24px;font-family:sans-serif">'
            f'<div style="background:#131F33;border-top:4px solid #{COLORS[level]:06X};'
            'border-radius:8px;padding:16px">'
            '<p style="color:#98A6BA;margin:0">mimamori · weekly report</p>'
            f'<h2 style="color:#EDF1F6;margin:4px 0 16px">{e(data["headline"])}</h2>'
            f'<table style="border-collapse:collapse;font-size:14px">{rows}</table>'
            f'{updates}'
            '<h3 style="color:#EDF1F6;margin:20px 0 8px">Alerts this week</h3>'
            f'<ul style="padding-left:18px;font-size:14px">{alerts}</ul></div></div>')


# ============================================================================
# Charts: the geometry is computed here and drawn as SVG by the templates, so
# the pages need no JavaScript and the CSP stays strict.
# ============================================================================

MAX_POINTS = 300


def _downsample(points: Sequence[tuple[int, float]], how: str = "max") -> list[tuple[int, float]]:
    if len(points) <= MAX_POINTS:
        return list(points)
    size = len(points) / MAX_POINTS
    out = []
    for i in range(MAX_POINTS):
        bucket = points[int(i * size):int((i + 1) * size)] or [points[-1]]
        out.append((bucket[-1][0], max(v for _, v in bucket) if how == "max" else bucket[-1][1]))
    return out


def sparkline(points: Sequence[tuple[int, float | None]], width: int = 180, height: int = 28) -> str:
    pts = [(t, v) for t, v in points if v is not None]
    if len(pts) < 2:
        return ""
    pts = _downsample(pts)
    t0, t1 = pts[0][0], pts[-1][0]
    lo, hi = min(v for _, v in pts), max(v for _, v in pts)
    if hi - lo < 4:  # keep small wiggles small
        mid = (hi + lo) / 2
        lo, hi = mid - 2, mid + 2
    span_t = max(t1 - t0, 1)
    return " ".join(f"{(t - t0) / span_t * width:.1f},"
                    f"{height - 2 - (v - lo) / (hi - lo) * (height - 4):.1f}" for t, v in pts)


def chart(series: list[dict], t0: int, t1: int, tz: dt.tzinfo, *, width: int = 420,
          height: int = 150, ymin: float | None = None, ymax: float | None = None,
          guide: float | None = None, step: bool = False) -> dict:
    """`series` items: {"points": [(ts, value)], "cls": css class, "area": bool}."""
    left, right, top, bottom = 30, 6, 8, 20
    pw, ph = width - left - right, height - top - bottom
    series = [dict(s, points=[(t, v) for t, v in s["points"] if v is not None]) for s in series]
    values = [v for s in series for _, v in s["points"]] + ([guide] if guide is not None else [])
    lo = ymin if ymin is not None else (min(values) if values else 0)
    hi = ymax if ymax is not None else (max(values) if values else 1)
    if step:  # counters start at zero, so a jump from 0 is visible
        lo = 0 if ymin is None else ymin
        if hi - lo < 1e-9:
            hi = lo + 10
    else:
        if hi - lo < 1e-9:
            lo, hi = lo - 4, hi + 4
        if ymin is None:
            pad = (hi - lo) * 0.08
            lo, hi = lo - pad, hi + pad
    span_t = max(t1 - t0, 1)

    def x(t: int) -> float:
        return left + (t - t0) / span_t * pw

    def y(v: float) -> float:
        return top + ph - (v - lo) / (hi - lo) * ph

    lines = []
    for s in series:
        pts = _downsample(s["points"], "last" if step else "max")
        if not pts:
            continue
        coords: list[str] = []
        prev_y = None
        for t, v in pts:
            if step and prev_y is not None:
                coords.append(f"{x(t):.1f},{prev_y:.1f}")
            prev_y = y(v)
            coords.append(f"{x(t):.1f},{prev_y:.1f}")
        if step:
            coords.append(f"{x(t1):.1f},{prev_y:.1f}")
        line = {"points": " ".join(coords), "cls": s.get("cls", "")}
        if s.get("area") and len(pts) > 1:
            line["area"] = (f"{x(pts[0][0]):.1f},{top + ph:.1f} " + " ".join(coords)
                            + f" {x(pts[-1][0]):.1f},{top + ph:.1f}")
        lines.append(line)

    def label(ts: int) -> str:
        d = dt.datetime.fromtimestamp(ts, tz)
        return d.strftime("%H:%M") if span_t <= 2 * DAY else f"{d.day} {d.strftime('%b')}"

    return {
        "w": width, "h": height, "left": left, "right": width - right, "lines": lines,
        "grid": [{"y": round(y(lo + (hi - lo) * f), 1), "label": f"{lo + (hi - lo) * f:.0f}"}
                 for f in (0, 0.5, 1)],
        "xlabels": [{"x": left, "label": label(t0), "anchor": "start"},
                    {"x": left + pw / 2, "label": label((t0 + t1) // 2), "anchor": "middle"},
                    {"x": width - right, "label": label(t1), "anchor": "end"}],
        "label_y": height - 5,
        "guide": round(y(guide), 1) if guide is not None and lo <= guide <= hi else None,
        "empty": not any(s["points"] for s in series),
    }


# ============================================================================
# Web page and agent API
# ============================================================================

AGENT_ID = protocol.AGENT_ID
# Redirect targets: local paths only (no "//host", no scheme), so no open redirect
LOCAL_PATH = re.compile(r"^/(?!/)[A-Za-z0-9/_\-]*$")
RANGES = {"7": 7, "30": 30, "90": 90, "365": 365}
# Model names of virtual disks, which have no SMART data of their own
VIRTUAL_DISK = re.compile(r"QEMU|VBOX|VMware|Virtual ?Disk|Msft|Hyper-V|Xen", re.I)
NUMBER_WORDS = ["No", "One", "Two", "Three", "Four", "Five", "Six", "Seven", "Eight", "Nine"]
WEEKDAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"]
SCRYPT = {"n": 2**14, "r": 8, "p": 1, "dklen": 32}
AGENT_IMAGE = "ghcr.io/pascal2108/mimamori-agent:0"  # pinned to the major version
# Simple brute-force protection: max. 5 failed logins per address in 15 minutes.
# There is no limit across all addresses: anyone could use it to keep the owner locked out.
MAX_TRIES, WINDOW = 5, 15 * 60
# A whole IPv6 /48 (65,536 networks of /64, common for business lines) gets 20 tries in all
MAX_TRIES_48 = 20


def limit_key(ip: str, prefix: int = 64) -> str:
    """The key failures are counted under: the address, or for IPv6 its network (/64 by
    default), since one device can use any address of its network."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return ip
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, prefix), strict=False))
    return str(addr)


class RateLimiter:
    """Failures per key in a sliding window, shared between request threads."""

    MAX_KEYS = 10000  # bounds the memory under a flood

    def __init__(self, limit: int, window: int):
        self.limit, self.window = limit, window
        self._hits: dict[str, deque] = defaultdict(deque)
        self._lock = threading.Lock()

    def blocked(self, key: str) -> bool:
        with self._lock:
            hits = self._hits.get(key)
            while hits and hits[0] < time.monotonic() - self.window:
                hits.popleft()
            return bool(hits) and len(hits) >= self.limit

    def hit(self, key: str) -> None:
        with self._lock:
            if key not in self._hits and len(self._hits) >= self.MAX_KEYS:
                # Forget the key whose last failure is the oldest. Never all at once: that
                # would lift every lockout for whoever floods the list.
                oldest = min(self._hits, key=lambda k: self._hits[k][-1] if self._hits[k] else 0)
                del self._hits[oldest]
            self._hits[key].append(time.monotonic())

    def clear(self, key: str) -> None:
        with self._lock:
            self._hits.pop(key, None)


def _secret_key(path: Path) -> bytes:
    if path.exists() and len(path.read_bytes()) >= 32:
        return path.read_bytes()
    key = secrets.token_bytes(32)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(key)
    return key


def _asset_version() -> str:
    """Changes whenever a static file changes, so browsers fetch the new one."""
    digest = hashlib.sha256()
    for path in sorted((BASE_DIR / "static").glob("*")):
        digest.update(path.read_bytes())
    return digest.hexdigest()[:10]


def create_app(cfg: Config | None = None, db: Database | None = None,
               monitor: Monitor | None = None):
    """The server. gunicorn calls it without arguments; tests pass their own parts."""
    from flask import (Flask, Response, abort, flash, jsonify, redirect, render_template,
                       request, session, url_for)
    from werkzeug.middleware.proxy_fix import ProxyFix

    started = cfg is None
    if cfg is None:
        cfg = load_config()
        log_unsafe(cfg)
    cfg.data_dir.mkdir(parents=True, exist_ok=True)
    db = db or Database(cfg.data_dir / "mimamori.db")
    monitor = monitor or Monitor(db, cfg, Notifier(cfg))
    tz = monitor.tz
    secret_key = _secret_key(cfg.data_dir / "secret_key")
    # The server's own key pair for the agent protocol. Losing it means every agent needs a
    # new key, so it lives next to the database in the data volume.
    server_keys = protocol.ServerKeys(_secret_key(cfg.data_dir / "server_key")[:32])

    app = Flask(__name__, root_path=str(BASE_DIR))
    # UNSAFE_HTTP drops the HTTPS-only flag (and the __Host- prefix, which requires it), so
    # that the browser keeps the cookie over plain HTTP
    app.config.update(
        SECRET_KEY=secret_key,
        SESSION_COOKIE_NAME="mimamori" if cfg.unsafe_http else "__Host-mimamori",
        SESSION_COOKIE_SECURE=not cfg.unsafe_http,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Strict",
        PERMANENT_SESSION_LIFETIME=dt.timedelta(hours=cfg.session_hours),
        MAX_CONTENT_LENGTH=4 * 1024 * 1024,
        MAX_FORM_MEMORY_SIZE=64 * 1024,
    )
    # Exactly one proxy in front: only its X-Forwarded-* entries are trusted, so a spoofed
    # header sent by the client is ignored. Without a proxy (BEHIND_PROXY off) the headers are
    # not trusted at all, since a client could otherwise choose its own address.
    if cfg.behind_proxy:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)

    salt = secrets.token_bytes(16)
    password_hash = hashlib.scrypt(cfg.admin_password.encode(), salt=salt, **SCRYPT)
    # Changes with the user name or password, which signs out every older session. It is part of
    # the session cookie, so the password goes through scrypt first: even with the cookie and
    # the secret key, guessing it stays slow. The salt is fixed, to keep sessions over a restart.
    epoch_salt = hashlib.sha256(b"epoch salt\0" + secret_key).digest()
    password_key = hashlib.scrypt(cfg.admin_password.encode(), salt=epoch_salt, **SCRYPT)
    session_epoch = hmac.new(secret_key, b"epoch\0" + cfg.admin_user.encode() + b"\0"
                             + password_key, hashlib.sha256).hexdigest()[:16]
    cfg.admin_password = ""  # only the hash stays in memory
    session_lock = threading.Lock()
    login_limiter = RateLimiter(MAX_TRIES, WINDOW)
    login_limiter_48 = RateLimiter(MAX_TRIES_48, WINDOW)
    agent_limiter = RateLimiter(30, 300)
    push_limiter = RateLimiter(20, 300)  # unknown push URLs per address
    api_limiter = RateLimiter(20, 300)  # wrong API tokens per address
    asset_version = _asset_version()

    # helpers --------------------------------------------------------------
    def client_ip() -> str:
        return request.remote_addr or "?"

    def is_local_host() -> bool:
        # Browsers keep HTTPS-only cookies for these addresses even over plain HTTP
        return request.host.rsplit(":", 1)[0].strip("[]") in ("localhost", "127.0.0.1", "::1")

    def fmt_time(ts: int | None, with_day: bool = True) -> str:
        if not ts:
            return "never"
        d = dt.datetime.fromtimestamp(ts, tz)
        today = dt.datetime.now(tz).date()
        hm = d.strftime("%H:%M")
        if not with_day:
            return hm
        if d.date() == today:
            return f"today {hm}"
        if (today - d.date()).days < 7:
            return f"{d.strftime('%a')} {hm}"
        return f"{d.day} {d.strftime('%b')} {hm}"

    def ago(ts: int | None) -> str:
        if not ts:
            return "never"
        s = max(0, int(time.time()) - ts)
        if s < 90:
            return "just now" if s < 30 else "1 min ago"
        if s < 3600:
            return f"{s // 60} min ago"
        return f"{s // 3600} h ago" if s < DAY else f"{s // DAY} days ago"

    app.jinja_env.filters.update(
        time=fmt_time, ago=ago, bytes=human_bytes, kind=kind_label,
        serial=lambda s: "no serial" if s.startswith("no-serial:") else s,
        num=lambda n: "–" if n is None else f"{n:,}",
        sev=lambda level: SEVERITY_NAMES.get(level, level))

    def agent_is_online(agent: dict) -> bool:
        limit = int(monitor.setting("agent_offline_minutes")) * 60
        return bool(agent["last_seen"]) and time.time() - agent["last_seen"] < limit

    def unsafe_notes() -> list[dict]:
        """The warnings shown on every page while an unsafe option is in effect.

        "soft" is a quieter line for a setting chosen on purpose; "strong" is for what puts
        this very connection at risk.
        """
        if cfg.unsafe_hide_warnings:  # chosen by the admin: the log is the only warning left
            return []
        notes = []
        if cfg.unsafe_http and not request.is_secure:
            notes.append({"level": "strong", "text": "This connection is not encrypted. Your "
                          "password and all drive data travel in plain text and can be read by "
                          "others on the network."})
        if cfg.unsafe_http_webhooks:
            notes.append({"level": "soft", "text": "UNSAFE_HTTP_WEBHOOKS is on: notifications "
                          "may be sent unencrypted."})
        if cfg.unsafe_smtp_plaintext:
            notes.append({"level": "soft", "text": "UNSAFE_SMTP_PLAINTEXT is on: mail and the "
                          "SMTP password may be sent unencrypted."})
        return notes

    def signed_in() -> bool:
        return (session.get("user") == cfg.admin_user and session.get("epoch") == session_epoch
                and session.get("gen") == monitor.setting("session_generation"))

    # security hooks -------------------------------------------------------
    # The agent API and the push URLs authenticate each request themselves (a signed message,
    # a secret URL) and use no session, so they need neither a login nor a CSRF token
    # The read-only API takes a token in the Authorization header, see api_token_check()
    agent_api = {"agent_heartbeat", "agent_report", "push_success", "push_action", "api_summary"}
    public = {"login", "static", "health", "favicon", *agent_api}

    @app.before_request
    def guard():
        endpoint = request.endpoint or ""
        if endpoint in agent_api:
            return None
        if endpoint not in public and not signed_in():
            session.clear()
            # The API never sends anyone to the login page: the path may be a secret push
            # URL, which would end up in the login link (and so in the browser history)
            if request.path.startswith("/api/"):
                if request.routing_exception is not None:
                    raise request.routing_exception  # 404, or 405 for a GET to a push URL
                abort(401)
            if request.method == "GET":
                return redirect(url_for("login", next=request.path))
            abort(401)
        # Every form carries a token only this session knows, so that another website
        # cannot act with the user's cookie (CSRF)
        if request.method == "POST":
            sent = request.form.get("csrf_token", "")
            expected = session.get("csrf", "")
            if not expected or not hmac.compare_digest(sent.encode(), expected.encode()):
                abort(400, "The form has expired. Reload the page and try again.")
        if "csrf" not in session and endpoint not in {"static", "health", "favicon"}:
            session["csrf"] = secrets.token_urlsafe(32)
        return None

    @app.after_request
    def headers(resp):
        resp.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
            "font-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; "
            "base-uri 'none'")
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cross-Origin-Opener-Policy"] = "same-origin"
        resp.headers["Cross-Origin-Resource-Policy"] = "same-origin"
        resp.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.endpoint != "static":
            resp.headers["Cache-Control"] = "no-store"
        # Browsers then use only HTTPS for this address for a year. Not with UNSAFE_HTTP,
        # where plain HTTP is wanted on purpose and would stop working.
        if request.is_secure and not cfg.unsafe_http:
            resp.headers["Strict-Transport-Security"] = "max-age=31536000"
        return resp

    @app.context_processor
    def common() -> dict:
        logged_in = signed_in()
        last_ts = db.one("SELECT MAX(last_report) AS t FROM agents")["t"] if logged_in else None
        interval = int(monitor.setting("scan_interval_minutes")) * 60
        return {
            "csrf_token": session.get("csrf", ""), "logged_in": logged_in,
            "unsafe_notes": unsafe_notes(), "v": asset_version, "version": VERSION,
            "last_check": last_ts, "next_check": (last_ts + interval) if last_ts else None,
        }

    @app.errorhandler(400)
    @app.errorhandler(401)
    @app.errorhandler(403)
    @app.errorhandler(404)
    @app.errorhandler(405)
    @app.errorhandler(409)
    @app.errorhandler(413)
    def error(exc):
        if request.path.startswith("/api/"):
            return jsonify(error=exc.name), exc.code
        return render_template("error.html", error=exc), exc.code

    @app.errorhandler(429)
    def too_many(exc):
        return jsonify(error="too many requests"), 429

    # login ----------------------------------------------------------------
    @app.route("/login", methods=["GET", "POST"])
    def login():
        error_msg = ""
        if request.method == "POST":
            ip = client_ip()
            key, wide = limit_key(ip), limit_key(ip, 48)
            if login_limiter.blocked(key) or login_limiter_48.blocked(wide):
                error_msg = "Too many failed attempts. Wait 15 minutes."
            else:
                user = request.form.get("username", "")[:128]
                password = request.form.get("password", "")[:1024]
                ok_user = hmac.compare_digest(user.encode(), cfg.admin_user.encode())
                ok_pw = hmac.compare_digest(
                    hashlib.scrypt(password.encode(), salt=salt, **SCRYPT), password_hash)
                if ok_user and ok_pw:
                    login_limiter.clear(key)
                    log.info("Login from %s", ip)
                    if not request.is_secure and not cfg.unsafe_http and not is_local_host():
                        log.warning("Login over plain HTTP: the browser will not keep the session "
                                    "cookie. Open the page through the HTTPS address of your "
                                    "reverse proxy (or, unsafe, set UNSAFE_HTTP).")
                    session.clear()
                    session.permanent = True
                    session.update(user=cfg.admin_user, epoch=session_epoch,
                                   gen=monitor.setting("session_generation"),
                                   csrf=secrets.token_urlsafe(32))
                    target = request.args.get("next", "")
                    return redirect(target if LOCAL_PATH.match(target) else url_for("overview"))
                # No sleep here: it would hold one of the few server threads, and the
                # lockout already limits the guessing
                login_limiter.hit(key)
                if wide != key:  # IPv6 only
                    login_limiter_48.hit(wide)
                log.warning("Failed login from %s", ip)
                error_msg = "Wrong user name or password."
        http_hint = not (cfg.unsafe_http or request.is_secure or is_local_host())
        return render_template("login.html", error=error_msg, http_hint=http_hint)

    @app.post("/logout")
    def logout():
        # Ends every session, also a copy of this cookie taken earlier
        with session_lock:
            db.set_setting("session_generation", int(monitor.setting("session_generation")) + 1)
        session.clear()
        return redirect(url_for("login"))

    @app.get("/health")
    def health():
        return Response("ok", mimetype="text/plain")

    @app.get("/favicon.ico")
    def favicon():
        return app.send_static_file("favicon.ico")

    # agent API ------------------------------------------------------------
    # Every agent message is signed with that agent's key and encrypted (see agent.py).
    # A message that fails counts against the sender's address, like a failed login.
    def agent_message(kind: str) -> tuple[dict, dict, Callable[[dict], Any]]:
        ip = client_ip()
        key = limit_key(ip)
        if agent_limiter.blocked(key):
            abort(429)
        agent_id = request.headers.get("X-Mimamori-Agent", "")
        row = db.one("SELECT * FROM agents WHERE id = ?", (agent_id,)) \
            if AGENT_ID.match(agent_id) else None
        try:
            if row is None:
                raise protocol.ProtocolError("unknown agent")
            ts, request_e, data = protocol.open_request(
                server_keys, protocol.b64d(row["public_key"], 32), agent_id, kind,
                request.get_json(silent=True))
        except protocol.ProtocolError:
            agent_limiter.hit(key)
            log.warning("Agent message from %s rejected: unknown agent or wrong key", ip)
            abort(401)
        if abs(time.time() * 1000 - ts) > protocol.MAX_CLOCK_SKEW_MS:
            log.warning("Agent %s: its clock differs from the server's by more than five "
                        "minutes", row["name"])
            abort(409)
        # Each time stamp only once and in increasing order: a recorded message cannot be replayed
        with db.transaction() as conn:
            accepted = conn.execute(
                "UPDATE agents SET last_message = ? WHERE id = ? AND last_message < ?",
                (ts, agent_id, ts)).rowcount == 1
        if not accepted:
            agent_limiter.hit(key)
            log.warning("Agent %s: a message came twice or out of order and was rejected",
                        row["name"])
            abort(401)
        return dict(row), data, lambda payload: jsonify(protocol.seal_response(
            server_keys, agent_id, kind, ts, request_e, payload))

    @app.post("/api/agent/v1/heartbeat")
    def agent_heartbeat():
        agent, data, reply = agent_message("heartbeat")
        return reply(monitor.heartbeat(agent, clean_text(data.get("version"), 32),
                                       clean_text(data.get("hostname"), 64)))

    @app.post("/api/agent/v1/report")
    def agent_report():
        agent, data, reply = agent_message("report")
        # Reports come hourly, or on "Check now"; more often only fills the database
        if agent["last_report"] and time.time() - agent["last_report"] < MIN_REPORT_SECONDS:
            abort(429)
        try:
            count = monitor.ingest(agent, data)
        except ValueError:
            abort(400)
        return reply({"ok": True, "drives": count})

    # push API -------------------------------------------------------------
    # The healthchecks.io scheme, which Backrest's "Healthchecks" hook and many scripts use.
    # POST only, so that a link preview or a browser cannot report a run by just opening it.
    def push(token: str, kind: str):
        key = limit_key(client_ip())
        if push_limiter.blocked(key):
            abort(429)
        # Every failure is handled here, the lookup included: Flask would log it with the
        # request path, which is the secret URL
        try:
            row = db.one("SELECT id FROM heartbeats WHERE token_hash = ?",
                         (push_token_hash(token),)) if PUSH_TOKEN.match(token) else None
        except Exception:
            log.exception("Looking up a push URL failed")
            abort(500)
        if row is None:
            push_limiter.hit(key)
            log.warning("Push to an unknown URL from %s", client_ip())  # never the URL itself
            abort(404)
        try:
            message = push_message(request.stream.read(MAX_PUSH_BODY))
            taken = monitor.record_push(row["id"], kind, message)
        except Exception:
            log.exception("Push for check %d failed", row["id"])
            abort(500)
        if not taken:
            abort(429)
        return Response("OK\n", mimetype="text/plain")

    @app.post("/api/push/v1/<token>")
    def push_success(token: str):
        return push(token, "success")

    @app.post("/api/push/v1/<token>/<action>")
    def push_action(token: str, action: str):
        if action in ("start", "fail", "log"):
            return push(token, action)
        if action.isdigit() and len(action) <= 3:  # a script's exit code: 0 is success
            return push(token, "success" if int(action) == 0 else "fail")
        abort(404)

    # read-only API --------------------------------------------------------
    # For Home Assistant and scripts: GET only, a token from Settings → API tokens in the
    # header "Authorization: Bearer mmr_…". Documented in docs/api.md; fields are only ever
    # added, a change that would break a client gets /api/v2/.
    def api_token_check() -> None:
        key = limit_key(client_ip())
        if api_limiter.blocked(key):
            abort(429)
        scheme, _, token = request.headers.get("Authorization", "").partition(" ")
        token = token.strip()
        row = None
        if scheme.lower() == "bearer" and API_TOKEN.match(token):
            # Looked up by its hash, so the lookup does not depend on the token's letters
            row = db.one("SELECT id, last_used FROM api_tokens WHERE token_hash = ?",
                         (api_token_hash(token),))
        if row is None:
            api_limiter.hit(key)
            log.warning("API request with a wrong or missing token from %s", client_ip())
            abort(401)
        now = int(time.time())
        if not row["last_used"] or now - row["last_used"] >= 60:  # not a write per poll
            db.execute("UPDATE api_tokens SET last_used = ? WHERE id = ?", (now, row["id"]))

    def api_ts(ts: int | None) -> int | None:
        return int(ts) if ts else None

    def api_sev(level: str | None) -> str:
        """high/middle/low as the API names them: critical, medium, low; none without one."""
        return SEVERITY_NAMES.get(level, "none") if level else "none"

    @app.get("/api/v1/summary")
    def api_summary():
        api_token_check()
        now = int(time.time())
        base = cfg.public_url or request.host_url.rstrip("/")
        agents, drives = drive_cards()
        items = attention_items(agents, drives)
        att = attention_summary(items)
        system = system_stats(agents)
        hosts = {a["id"]: a["name"] for a in agents}
        up = uptimes((1, 30))
        monitors = [monitor_view(dict(r), now) for r in db.all(
            "SELECT * FROM monitors ORDER BY name COLLATE NOCASE")]
        pushes = [heartbeat_view(dict(r), now) for r in db.all(
            "SELECT * FROM heartbeats ORDER BY name COLLATE NOCASE")]
        images = [image_view(dict(r)) for r in db.all(
            "SELECT * FROM images ORDER BY name COLLATE NOCASE")]
        alerts = db.all("SELECT al.*, a.name AS host FROM alerts al LEFT JOIN agents a "
                        "ON a.id = al.agent_id ORDER BY al.ts DESC, al.id DESC LIMIT 10")
        return jsonify({
            "api_version": API_VERSION,
            "server": {"version": VERSION, "generated": now, "url": base},
            "status": {
                "severity": api_sev(att["worst"]),
                "problems": att["total"],
                "headline": POND[att["worst"]] if drives or items else "The pond is still.",
                "by_severity": {SEVERITY_NAMES[k]: v for k, v in att["levels"].items()},
                "by_kind": att["kinds"],
            },
            "attention": [{"severity": api_sev(i["level"]), "kind": i["kind"],
                           "count": i["count"], "host": i["host"], "text": i["text"],
                           "url": base + i["url"]} for i in items],
            "counts": {
                "hosts": len(agents),
                "hosts_offline": sum(1 for a in agents if a["last_seen"] and not a["online"]),
                "drives": {s: sum(1 for d in drives if d["status"] == s) for s in STATUS_ORDER},
                "security_updates": {SEVERITY_NAMES[k]: v
                                     for k, v in system["updates"].items()},
                "reboot_required": system["reboot"],
                "storage_problems": system["storage"],
                "monitors": {s: sum(1 for m in monitors if m["state"] == s)
                             for s in ("up", "down", "pending", "paused")},
                "push_checks": {s: sum(1 for h in pushes if h["state"] == s)
                                for s in ("up", "late", "failed", "new", "paused")},
                "docker_images": {s: sum(1 for i in images if i["state"] == s)
                                  for s in ("current", "available", "error", "pending")},
            },
            "hosts": [{
                "id": a["id"], "name": a["name"], "location": a["location"],
                "online": a["online"], "last_seen": api_ts(a["last_seen"]),
                "last_report": api_ts(a["last_report"]), "agent_version": a["agent_version"],
                "hostname": a["hostname"],
                "os": {"name": a["os"].get("name", ""), "kernel": a["os"].get("kernel", "")},
                "reboot_required": bool(a["os"].get("reboot")),
                "security_updates": dict({SEVERITY_NAMES[k]: v for k, v in
                                          a["update_counts"].items()}, total=a["update_total"]),
                "updates_checked": api_ts(a["updates_checked"]),
                "filesystems": [{"name": f["name"], "type": f["fstype"], "total": f["total"],
                                 "used": f["used"], "free": f["free"],
                                 "used_percent": f["percent"],
                                 "level": f["level"] or "ok"} for f in a["filesystems"]],
                "url": base + url_for("host", agent_id=a["id"]),
            } for a in agents],
            "drives": [{
                "id": d["id"], "host_id": d["agent_id"], "host": hosts.get(d["agent_id"], ""),
                "name": drive_name(d), "model": d["model"], "device": d["device"],
                "serial": "" if d["serial"].startswith("no-serial:") else d["serial"],
                "firmware": d["firmware"], "kind": d["kind"], "capacity": d["capacity"],
                "status": d["status"], "summary": d["summary"],
                "issues": [{"metric": k, "level": v["level"], "text": v["text"]}
                           for k, v in d["issues"].items()],
                "muted": bool(d["muted"]), "standby": bool(d["standby"]),
                "no_smart": d["no_smart"], "temperature_ignored": bool(d["temp_ignored"]),
                "temperature": d["latest"].get("temp"),
                "power_on_hours": d["latest"].get("power_on_hours"),
                "wear_percent": d["latest"].get("wear"),
                "reallocated_sectors": d["latest"].get("reallocated"),
                "pending_sectors": d["latest"].get("pending"),
                "media_errors": d["latest"].get("media_errors"),
                "firmware_update": api_sev(d["fw"]["level"]) if d["fw"] else None,
                "last_seen": api_ts(d["last_seen"]),
                "url": base + url_for("drive", drive_id=d["id"]),
            } for d in sorted(drives, key=lambda d: (hosts.get(d["agent_id"], ""), d["device"]))],
            "monitors": [{
                "id": m["id"], "name": m["name"], "kind": m["kind"], "target": m["display"],
                "status": m["state"], "last_check": api_ts(m["last_check"]),
                "response_ms": m["last_ms"], "last_error": m["last_error"],
                "certificate_expires": api_ts(m["tls_expires"]),
                "certificate_expiring": bool(m["tls_level"]),
                "uptime_24h": up.get(m["id"], {}).get(1),
                "uptime_30d": up.get(m["id"], {}).get(30),
                "url": base + url_for("monitor_page", monitor_id=m["id"]),
            } for m in monitors],
            "push_checks": [{
                "id": h["id"], "name": h["name"], "status": h["state"],
                "running": bool(h["running"]), "last_ping": api_ts(h["last_ping"]),
                "last_success": api_ts(h["last_success"]),
                "deadline": None if h["paused"] else api_ts(h["deadline"]),
                "interval": h["interval"],
                "url": base + url_for("push_page", heartbeat_id=h["id"]),
            } for h in pushes],
            "docker_images": [{
                "id": i["id"], "name": i["name"], "image": i["display"],
                "version": i["version"], "latest": i["latest"] or None, "state": i["state"],
                "checked": api_ts(i["checked"]), "error": i["error"],
                "url": base + url_for("docker_page") + f"#image-{i['id']}",
            } for i in images],
            "alerts": [{"ts": a["ts"], "kind": a["kind"], "level": a["level"],
                        "title": a["title"], "host": a["host"] or ""} for a in alerts],
        })

    # pages ----------------------------------------------------------------
    def drive_cards() -> tuple[list[dict], list[dict]]:
        agents = [dict(a) for a in db.all("SELECT * FROM agents ORDER BY name COLLATE NOCASE")]
        drives = [dict(d) for d in db.all("SELECT * FROM drives")]
        latest = {r["drive_id"]: dict(r) for r in db.all(
            "SELECT s.* FROM samples s JOIN (SELECT drive_id, MAX(id) AS id FROM samples "
            "GROUP BY drive_id) m ON m.id = s.id")}
        history: dict[int, list] = defaultdict(list)
        for r in db.all("SELECT drive_id, ts, temp FROM samples WHERE ts >= ? ORDER BY ts",
                        (int(time.time()) - 14 * DAY,)):
            history[r["drive_id"]].append((r["ts"], r["temp"]))
        by_agent: dict[str, list] = defaultdict(list)
        for d in drives:
            d["latest"] = latest.get(d["id"], {})
            d["issues"] = json.loads(d["issues"])
            d["fw"] = json.loads(d["firmware_issue"])
            s = d["latest"]
            # Answers, but without any health value: virtual disks, some USB enclosures
            d["no_smart"] = bool(s) and d["status"] != "missing" and not d["standby"] and all(
                s.get(k) is None for k in ("temp", "power_on_hours", "wear", "reallocated",
                                           "media_errors"))
            d["virtual"] = bool(VIRTUAL_DISK.search(d["model"] or ""))
            d["spark"] = "" if d["temp_ignored"] else sparkline(history.get(d["id"], []))
            if d["temp_ignored"] and d["latest"]:  # faulty sensor: not shown, not "warmest"
                d["latest"]["temp"] = None
            by_agent[d["agent_id"]].append(d)
        hosts = {r["agent_id"]: r for r in db.all("SELECT agent_id, os_info, updates, checked "
                                                  "FROM hosts")}
        filesystems = fs_by_agent()
        for a in agents:
            a["online"] = agent_is_online(a)
            a["drives"] = sorted(by_agent.get(a["id"], []),
                                 key=lambda d: (STATUS_ORDER.get(d["status"], 9), d["device"]))
            a.update(host_summary(hosts.get(a["id"]), a["drives"]))
            a["filesystems"] = filesystems.get(a["id"], [])
            a["fs_elsewhere"] = attach_filesystems(a["drives"], a["filesystems"])
        return agents, drives

    def fs_by_agent(agent_id: str | None = None) -> dict[str, list[dict]]:
        return load_filesystems(db, int(monitor.setting("fs_warn_percent")),
                                int(monitor.setting("fs_crit_percent")), agent_id)

    def attach_filesystems(drives: list[dict], filesystems: list[dict]) -> list[dict]:
        """Gives each drive the filesystems on it (d["fs"]), and each filesystem links to its
        drives (fs["drives"]). Returns those on no known drive (ZFS, virtual disks)."""
        by_device = {d["device"]: d for d in drives}
        elsewhere = []
        for d in drives:
            d["fs"] = []
        for fs in filesystems:
            fs["drives"] = [by_device[dev] for dev in fs["devices"] if dev in by_device]
            for d in fs["drives"]:
                d["fs"].append(fs)
            if not fs["drives"]:
                elsewhere.append(fs)
        return elsewhere

    def host_summary(host: sqlite3.Row | None, drives: list[dict]) -> dict:
        updates = json.loads(host["updates"]) if host else []
        progress = monitor.update_progress(host["agent_id"]) if host else None
        return {"os": json.loads(host["os_info"]) if host else {},
                "updates_checked": host["checked"] if host else None,
                "update_progress": progress,
                # Due, but the check thread has not got to it yet (it looks once a minute)
                "update_queued": bool(host and progress is None and host["checked"] is None
                                      and monitor.setting("updates_check_enabled")),
                "update_counts": {s: sum(1 for u in updates if u["level"] == s) for s in SEVERITIES},
                "update_total": len(updates),
                "firmware_issues": sum(1 for d in drives if d.get("fw"))}

    def attention_items(agents: list[dict], drives: list[dict]) -> list[dict]:
        """Everything that needs you, in one ranking (high/middle/low, shown as critical/
        medium/low), worst first. Drive problems are red when critical, updates gold."""
        items: list[dict] = []

        def add(level: str, kind: str, count: int, host: str, text: str, url: str) -> None:
            tone = "quiet" if level == "low" else \
                "crit" if level == "high" and kind in ("drive", "agent", "storage", "monitor", "push") \
                else "warn"
            items.append({"level": level, "kind": kind, "count": count, "host": host,
                          "text": text, "url": url, "tone": tone})

        names = {a["id"]: a["name"] for a in agents}
        for a in agents:
            url = url_for("host", agent_id=a["id"])
            if a["last_seen"] and not a["online"]:
                add("high", "agent", 1, a["name"], f"{a['name']} stopped reporting", url)
            if a["os"].get("reboot"):  # a kernel update is installed, but not running yet
                add("middle", "updates", 1, a["name"], f"{a['name']}: reboot to run the "
                    f"installed kernel update ({a['os']['reboot']})", url)
            for fs in a["filesystems"]:
                if fs["level"]:
                    add("high" if fs["level"] == "crit" else "middle", "storage", 1, a["name"],
                        f"{fs['name']} on {a['name']} is "
                        f"{'almost full' if fs['level'] == 'crit' else 'filling up'}: "
                        f"{fs['percent']} % used, {human_bytes(fs['free'])} free",
                        url + "#storage")
            for level in reversed(SEVERITIES):
                if n := a["update_counts"][level]:
                    add(level, "updates", n, a["name"], f"{a['name']}: {n} {SEVERITY_NAMES[level]} "
                        f"security update{'s' if n != 1 else ''} missing", url)
        for d in drives:
            host, url = names.get(d["agent_id"], ""), url_for("drive", drive_id=d["id"])
            if level := drive_rank(d["status"], d["issues"]):
                add(level, "drive", 1, host, f"{drive_name(d)} on {host}: "
                    f"{d['summary'] or d['status']}", url)
            if d["fw"]:
                add(d["fw"]["level"], "firmware", 1, host,
                    f"{drive_name(d)} on {host}: firmware update recommended", url)
        now = int(time.time())
        for m in db.all("SELECT * FROM monitors WHERE paused = 0 AND "
                        "(status = 'down' OR tls_level != '') ORDER BY name COLLATE NOCASE"):
            url = url_for("monitor_page", monitor_id=m["id"])
            if m["status"] == "down":
                add("high", "monitor", 1, "", f"{m['name']} is down: "
                    f"{m['last_error'] or 'no answer'}", url)
            if m["tls_level"] and m["tls_expires"]:
                days = max(0, (m["tls_expires"] - now) // DAY)
                add("middle", "monitor", 1, "", f"The certificate of {m['name']} expires in "
                    f"{days} day{'s' if days != 1 else ''}", url)
        for hb in db.all("SELECT * FROM heartbeats WHERE paused = 0 AND "
                         "status IN ('late', 'failed') ORDER BY name COLLATE NOCASE"):
            add("high", "push", 1, "", f"{hb['name']} "
                + ("failed" if hb["status"] == "failed" else "is overdue"),
                url_for("push_page", heartbeat_id=hb["id"]))
        for img in db.all("SELECT * FROM images WHERE latest != '' AND error = '' "
                          "ORDER BY name COLLATE NOCASE"):
            add("middle", "docker", 1, "", image_update_text(dict(img)),
                url_for("docker_page") + f"#image-{img['id']}")
        items.sort(key=lambda i: -SEVERITIES.index(i["level"]))
        return items

    def attention_summary(items: list[dict]) -> dict:
        tones = {i["tone"] for i in items}
        return {
            "total": sum(i["count"] for i in items),
            "worst": items[0]["level"] if items else None,
            "tone": "crit" if "crit" in tones else "warn" if "warn" in tones else "quiet",
            "levels": {lvl: sum(i["count"] for i in items if i["level"] == lvl)
                       for lvl in reversed(SEVERITIES)},
            "kinds": {k: sum(i["count"] for i in items if i["kind"] == k)
                      for k in ("updates", "drive", "firmware", "agent", "storage", "monitor",
                                "push", "docker")},
            "hosts": list(dict.fromkeys(i["host"] for i in items if i["host"])),
        }

    def drive_stats(agents: list[dict], drives: list[dict]) -> dict:
        warm = [d for d in drives if d["latest"].get("temp") is not None
                and d["status"] != "missing"]
        return {
            "offline": sum(1 for a in agents if a["last_seen"] and not a["online"]),
            "no_smart": [d for d in drives if d["no_smart"]],
            "counts": {s: sum(1 for d in drives if d["status"] == s) for s in STATUS_ORDER},
            "healthy": sum(1 for d in drives if d["status"] == "healthy" and not d["no_smart"]),
            "firmware": sum(1 for d in drives if d["fw"]),
            "warmest": max(warm, key=lambda d: d["latest"]["temp"], default=None)}

    def system_stats(agents: list[dict]) -> dict:
        """Hosts with what the overview and the systems page show about their system."""
        for a in agents:
            a["fullest"] = max(a["filesystems"], key=lambda f: f["percent"], default=None)
            a["os_reported"] = bool(a["os"])
        return {
            "updates": {s: sum(a["update_counts"][s] for a in agents) for s in SEVERITIES},
            "update_total": sum(a["update_total"] for a in agents),
            "reboot": sum(1 for a in agents if a["os"].get("reboot")),
            "storage": sum(1 for a in agents for f in a["filesystems"] if f["level"]),
            "reported": sum(1 for a in agents if a["os"]),
            "checking": any(a["update_progress"] is not None or a["update_queued"]
                            for a in agents),
            "enabled": monitor.setting("updates_check_enabled")}

    @app.get("/")
    def overview():
        """One page for everything, drives, systems and Docker side by side; each has its
        own page with the details."""
        agents, drives = drive_cards()
        items = attention_items(agents, drives)
        att = attention_summary(items)
        lead = POND[att["worst"]] if drives or items else "The pond is still."
        images = [image_view(dict(r)) for r in db.all(
            "SELECT * FROM images ORDER BY name COLLATE NOCASE")]
        pushes = [dict(r) for r in db.all("SELECT status, paused FROM heartbeats")]
        monitors = [dict(r) for r in db.all("SELECT status, paused FROM monitors")]
        system = system_stats(agents)
        return render_template(
            "overview.html", agents=agents, drives=drives, lead=lead, items=items, att=att,
            ds=drive_stats(agents, drives), sys=system,
            drive_items=[i for i in items if i["kind"] in ("drive", "firmware", "agent")],
            images=images, update_text=image_update_text,
            image_counts={k: sum(1 for i in images if i["state"] == k)
                          for k in ("available", "error", "pending", "current")},
            watch={"monitors": len(monitors),
                   "down": sum(1 for m in monitors if m["status"] == "down" and not m["paused"]),
                   "pushes": len(pushes),
                   "push_bad": sum(1 for p in pushes if p["status"] in ("late", "failed")
                                   and not p["paused"])},
            refresh=system["checking"],
            alerts=db.all("SELECT al.*, a.name AS host FROM alerts al LEFT JOIN agents a "
                          "ON a.id = al.agent_id ORDER BY al.ts DESC, al.id DESC LIMIT 5"),
            today=dt.datetime.now(tz),
            report_next=monitor.next_report_time() if monitor.setting("report_enabled") else None,
            report_last=int(monitor.setting("report_delivered")),
            channels=monitor.report_channels())

    @app.get("/drives")
    def drives_page():
        agents, drives = drive_cards()
        return render_template("drives.html", agents=agents, drives=drives,
                               ds=drive_stats(agents, drives))

    @app.get("/systems")
    def systems_page():
        agents, _ = drive_cards()
        system = system_stats(agents)
        return render_template("systems.html", agents=agents, sys=system,
                               refresh=system["checking"],
                               fs_limits={"warn": monitor.setting("fs_warn_percent"),
                                          "crit": monitor.setting("fs_crit_percent")})

    def get_drive(drive_id: int) -> dict:
        row = db.one("SELECT d.*, a.name AS host, a.location FROM drives d JOIN agents a "
                     "ON a.id = d.agent_id WHERE d.id = ?", (drive_id,))
        if row is None:
            abort(404)
        return dict(row)

    @app.get("/host/<agent_id>")
    def host(agent_id: str):
        agent = get_agent(agent_id)
        agent["online"] = agent_is_online(agent)
        row = db.one("SELECT * FROM hosts WHERE agent_id = ?", (agent_id,))
        drives = [dict(d) for d in db.all("SELECT * FROM drives WHERE agent_id = ? "
                                          "ORDER BY device", (agent_id,))]
        for d in drives:
            d["fw"] = json.loads(d["firmware_issue"])
        filesystems = fs_by_agent(agent_id).get(agent_id, [])
        attach_filesystems(drives, filesystems)
        add_history(agent_id, filesystems)
        return render_template(
            "host.html", a=agent, h=dict(row) if row else None, drives=drives,
            filesystems=filesystems,
            fullest=max(filesystems, key=lambda f: f["percent"], default=None),
            fs_limits={"warn": monitor.setting("fs_warn_percent"),
                       "crit": monitor.setting("fs_crit_percent")},
            summary=(summary := host_summary(row, drives)),
            refresh=summary["update_progress"] is not None or summary["update_queued"],
            updates=(updates := json.loads(row["updates"]) if row else []),
            upgrades=json.loads(row["upgrades"]) if row and row["upgrades"] else None,
            security_sources={u["package"] for u in updates},
            packages=json.loads(row["packages"]) if row else [],
            check_enabled=monitor.setting("updates_check_enabled"),
            next_check=monitor.next_update_check(row))

    def add_history(agent_id: str, filesystems: list[dict]) -> None:
        """The last 30 days of each filesystem: a sparkline of its percentage and its trend."""
        since = int(time.time()) - 30 * DAY
        points: dict[str, list] = defaultdict(list)
        for r in db.all("SELECT name, ts, used, total FROM fs_samples WHERE agent_id = ? "
                        "AND ts >= ? ORDER BY ts", (agent_id, since)):
            points[r["name"]].append((r["ts"], r["used"], r["total"]))
        for fs in filesystems:
            pts = points.get(fs["name"], [])
            fs["spark"] = sparkline([(t, u * 100 / s) for t, u, s in pts if s])
            fs["trend"] = fs_trend([(t, u) for t, u, _ in pts], fs["free"])

    @app.post("/host/<agent_id>/check-updates")
    def host_check_updates(agent_id: str):
        agent = get_agent(agent_id)
        monitor.request_update_check(agent["id"])
        flash("The packages are checked for missing updates within a minute or two."
              if monitor.setting("updates_check_enabled") else
              "The update check is turned off in Settings → Updates.")
        return redirect(url_for("host", agent_id=agent["id"]))

    @app.get("/drive/<int:drive_id>")
    def drive(drive_id: int):
        d = get_drive(drive_id)
        d["issues"] = json.loads(d["issues"])
        d["fw"] = json.loads(d["firmware_issue"])
        days = RANGES.get(request.args.get("range", "30"), 30)
        now = int(time.time())
        since = now - days * DAY
        samples = [dict(r) for r in db.all(
            "SELECT ts, temp, reallocated, pending, uncorrectable, crc_errors, media_errors, wear "
            "FROM samples WHERE drive_id = ? AND ts >= ? ORDER BY ts", (drive_id, since))]
        latest = db.one("SELECT * FROM samples WHERE drive_id = ? ORDER BY ts DESC, id DESC "
                        "LIMIT 1", (drive_id,))
        latest = dict(latest) if latest else {}
        week_ago = db.one(
            "SELECT * FROM samples WHERE drive_id = ? AND ts <= ? AND attrs IS NOT NULL "
            "ORDER BY ts DESC LIMIT 1", (drive_id, now - 7 * DAY)) or db.one(
            "SELECT * FROM samples WHERE drive_id = ? AND attrs IS NOT NULL ORDER BY ts LIMIT 1",
            (drive_id,))
        week_ago = dict(week_ago) if week_ago else {}
        filesystems = fs_by_agent(d["agent_id"]).get(d["agent_id"], [])
        attach_filesystems([d], filesystems)
        add_history(d["agent_id"], d["fs"])
        thresholds = monitor.thresholds_for(d)
        temp_limits = thresholds["temp"].get(d["kind"]) or thresholds["temp"]["unknown"]

        attrs = json.loads(latest.get("attrs") or "[]")
        old_attrs = {(a["id"], a["name"]): a for a in json.loads(week_ago.get("attrs") or "[]")}
        for a in attrs:
            old = old_attrs.get((a["id"], a["name"]))
            a["delta"] = (a["raw"] - old["raw"]) if old and a["raw"] is not None \
                and old["raw"] is not None else None

        def series(key: str) -> list:
            return [(s["ts"], s[key]) for s in samples]

        def delta(key: str) -> int | None:
            if latest.get(key) is None or week_ago.get(key) is None:
                return None
            return latest[key] - week_ago[key]

        has = {k: any(s[k] is not None for s in samples) for k in (
            "reallocated", "pending", "uncorrectable", "crc_errors", "media_errors", "wear")}
        sectors = [{"points": series("reallocated"), "cls": "line-crit"},
                   {"points": series("pending"), "cls": "line-warn"}]
        if not has["reallocated"] and not has["pending"] and has["media_errors"]:
            sectors = [{"points": series("media_errors"), "cls": "line-crit"}]
        charts = {
            "temp": chart([{"points": series("temp"), "cls": "line-ok", "area": True}],
                          since, now, tz, guide=temp_limits["warn"]),
            "sectors": chart(sectors, since, now, tz, step=True),
            "crc": chart([{"points": series("crc_errors"), "cls": "line-ok"}], since, now, tz,
                         step=True),
            "uncorrectable": chart([{"points": series("uncorrectable"), "cls": "line-warn"}],
                                   since, now, tz, step=True),
            "wear": chart([{"points": series("wear"), "cls": "line-warn"}], since, now, tz,
                          ymin=0, ymax=100),
        }
        return render_template(
            "drive.html", d=d, latest=latest, attrs=attrs, charts=charts, has=has, delta=delta,
            range_days=days, ranges=RANGES, temp_limits=temp_limits, thresholds=thresholds,
            overrides=json.loads(d["overrides"]), growth_choices=GROWTH_CHOICES,
            alerts=db.all("SELECT * FROM alerts WHERE drive_id = ? ORDER BY ts DESC, id DESC "
                          "LIMIT 8", (drive_id,)),
            growth_days=int(monitor.setting("growth_window_days")))

    def form_int(name: str, lo: int, hi: int, *, optional: bool = False) -> int | None:
        raw = request.form.get(name, "").strip()
        if raw == "" and optional:
            return None
        try:
            v = int(raw)
        except ValueError:
            abort(400, f"{name} must be a whole number")
        if not lo <= v <= hi:
            abort(400, f"{name} must be between {lo} and {hi}")
        return v

    def threshold_form(kinds: tuple[str, ...]) -> dict:
        """The threshold fields present in the form; an empty field turns that limit off."""
        out: dict[str, Any] = {"temp": {}}
        for kind in kinds:
            pair = {lvl: form_int(f"temp_{kind}_{lvl}", 0, 120, optional=True)
                    for lvl in ("warn", "crit") if f"temp_{kind}_{lvl}" in request.form}
            if pair:
                out["temp"][kind] = pair
        if not out["temp"]:
            del out["temp"]
        for metric in ("wear", *COUNTERS):
            hi = 100 if metric == "wear" else 10**9
            conf: dict[str, Any] = {lvl: form_int(f"{metric}_{lvl}", 0, hi, optional=True)
                                    for lvl in ("warn", "crit")
                                    if f"{metric}_{lvl}" in request.form}
            growth = request.form.get(f"{metric}_growth", "")
            if growth in GROWTH_CHOICES and metric != "wear":
                conf["growth"] = growth
            if conf:
                out[metric] = conf
        return out

    @app.post("/drive/<int:drive_id>/thresholds")
    def drive_thresholds(drive_id: int):
        d = get_drive(drive_id)
        overrides = {} if request.form.get("reset") else threshold_form((d["kind"],))
        old_temp = json.loads(d["overrides"]).get("temp")
        if d["temp_ignored"] and old_temp and not request.form.get("reset"):
            overrides["temp"] = old_temp  # its fields are hidden while ignored: keep it
        # Store only what differs from the global settings
        base = merge_thresholds(monitor.setting("thresholds"), None)
        if "temp" in overrides:
            gbase = base["temp"].get(d["kind"], base["temp"]["unknown"])
            pair = {k: v for k, v in overrides["temp"].get(d["kind"], {}).items()
                    if gbase.get(k) != v}
            if pair:
                overrides["temp"] = {d["kind"]: pair}
            else:
                del overrides["temp"]
        for metric in [m for m in overrides if m != "temp"]:
            overrides[metric] = {k: v for k, v in overrides[metric].items()
                                 if base[metric].get(k) != v}
            if not overrides[metric]:
                del overrides[metric]
        db.execute("UPDATE drives SET overrides = ? WHERE id = ?", (json.dumps(overrides), drive_id))
        monitor.reevaluate(drive_id)
        flash("Thresholds saved." if overrides else "Using the global thresholds.")
        return redirect(url_for("drive", drive_id=drive_id) + "#thresholds")

    @app.post("/drive/<int:drive_id>/temperature")
    def drive_temperature(drive_id: int):
        d = get_drive(drive_id)
        db.execute("UPDATE drives SET temp_ignored = ? WHERE id = ?",
                   (0 if d["temp_ignored"] else 1, drive_id))
        monitor.reevaluate(drive_id)
        flash("Temperature is checked again." if d["temp_ignored"] else
              "Temperature ignored: it no longer counts towards this drive's status, alerts "
              "or reports.")
        return redirect(url_for("drive", drive_id=drive_id) + "#thresholds")

    @app.post("/drive/<int:drive_id>/mute")
    def drive_mute(drive_id: int):
        d = get_drive(drive_id)
        db.execute("UPDATE drives SET muted = ? WHERE id = ?", (0 if d["muted"] else 1, drive_id))
        flash("Alerts unmuted." if d["muted"] else
              "Alerts muted. They still show up here, but no notifications are sent.")
        return redirect(url_for("drive", drive_id=drive_id))

    @app.post("/drive/<int:drive_id>/forget")
    def drive_forget(drive_id: int):
        get_drive(drive_id)
        db.execute("DELETE FROM drives WHERE id = ?", (drive_id,))
        flash("Drive and its history removed.")
        return redirect(url_for("overview"))

    @app.get("/alerts")
    def alerts():
        page = max(1, min(request.args.get("page", 1, type=int) or 1, 10000))
        per = 50
        rows = db.all("SELECT al.*, a.name AS host FROM alerts al "
                      "LEFT JOIN agents a ON a.id = al.agent_id "
                      "ORDER BY al.ts DESC, al.id DESC LIMIT ? OFFSET ?",
                      (per + 1, (page - 1) * per))
        return render_template("alerts.html", alerts=rows[:per], page=page,
                               has_next=len(rows) > per)

    # status monitor -------------------------------------------------------
    status_order = {"down": 0, "pending": 1, "up": 2, "paused": 3}
    status_ranges = {"1": 1, "7": 7, "30": 30, "90": 90}
    beat_count = 40

    def get_monitor(monitor_id: int) -> dict:
        row = db.one("SELECT * FROM monitors WHERE id = ?", (monitor_id,))
        if row is None:
            abort(404)
        return dict(row)

    def monitor_view(m: dict, now: int) -> dict:
        m["display"] = monitor_target(m)
        m["kind_label"] = MONITOR_KINDS.get(m["kind"], m["kind"])
        m["state"] = "paused" if m["paused"] else m["status"]
        m["tls_days"] = max(0, (m["tls_expires"] - now) // DAY) if m["tls_expires"] else None
        m["interval_label"] = MONITOR_INTERVALS.get(m["interval"], f"{m['interval']} s")
        return m

    def uptimes(days: Sequence[int], monitor_id: int | None = None) -> dict[int, dict]:
        """monitor id -> {days: share of checks that were up, or None without checks}"""
        now = int(time.time())
        out: dict[int, dict] = defaultdict(dict)
        for d in days:
            for mid, share in monitor_uptime(db, now - d * DAY, monitor_id).items():
                out[mid][d] = share
        return out

    def beats(samples: Sequence[sqlite3.Row]) -> list[dict]:
        """The last checks as small bars, the newest on the right."""
        last = list(samples)[-beat_count:]
        offset = beat_count - len(last)
        return [{"x": (offset + i) * 4, "cls": "ok" if s["ok"] else "fail",
                 "title": f"{fmt_time(s['ts'])}: " + (f"up, {s['ms']} ms" if s["ok"] else "down")}
                for i, s in enumerate(last)]

    def availability(history: Sequence[dict], t0: int, t1: int,
                     buckets: int = 90) -> list[dict]:
        """The range in `buckets` slices: all up, partly down, down, or no checks."""
        counts = [[0, 0] for _ in range(buckets)]
        span = max(t1 - t0, 1)
        for h in history:
            i = min(buckets - 1, max(0, (h["ts"] - t0) * buckets // span))
            counts[i][0] += h["ok"]
            counts[i][1] += h["checks"] - h["ok"]
        out = []
        for i, (up, down) in enumerate(counts):
            cls = "none" if not up and not down else "fail" if not up else "part" if down else "ok"
            start = t0 + span * i // buckets
            text = "no checks" if cls == "none" else f"{up} up, {down} down"
            out.append({"x": i * 4, "cls": cls, "title": f"from {fmt_time(start)}: {text}"})
        return out

    @app.get("/status")
    def status_page():
        now = int(time.time())
        rows = [monitor_view(dict(r), now) for r in db.all(
            "SELECT * FROM monitors ORDER BY name COLLATE NOCASE")]
        up = uptimes((1, 30))
        for m in rows:
            samples = db.all("SELECT ts, ok, ms FROM monitor_samples WHERE monitor_id = ? "
                             "AND ts >= ? ORDER BY ts", (m["id"], now - DAY))
            m["beats"] = beats(samples)
            m["spark"] = sparkline([(s["ts"], s["ms"]) for s in samples if s["ok"]])
            m["uptime"] = up.get(m["id"], {})
        rows.sort(key=lambda m: status_order.get(m["state"], 9))
        counts = {s: sum(1 for m in rows if m["state"] == s) for s in status_order}
        pushes = [heartbeat_view(dict(r), now) for r in db.all(
            "SELECT * FROM heartbeats ORDER BY name COLLATE NOCASE")]
        pushes.sort(key=lambda h: push_order.get(h["state"], 9))
        return render_template("status.html", monitors=rows, counts=counts, pushes=pushes,
                               push_problems=sum(1 for h in pushes
                                                 if h["state"] in ("late", "failed")),
                               refresh=True, refresh_every=30)

    # push checks ----------------------------------------------------------
    push_order = {"failed": 0, "late": 1, "new": 2, "up": 3, "paused": 4}

    def get_heartbeat(heartbeat_id: int) -> dict:
        row = db.one("SELECT * FROM heartbeats WHERE id = ?", (heartbeat_id,))
        if row is None:
            abort(404)
        return dict(row)

    def heartbeat_view(hb: dict, now: int) -> dict:
        hb["state"] = "paused" if hb["paused"] else hb["status"]
        hb["interval_label"] = PUSH_INTERVALS.get(hb["interval"], human_duration(hb["interval"]))
        hb["grace_label"] = human_duration(hb["grace"])
        hb["deadline"] = push_deadline(hb)
        return hb

    def render_push_url(hb: dict, token: str):
        # Shown once: the server keeps only a hash of the secret
        return render_template("push_url.html", hb=hb, url=(
            cfg.public_url or request.host_url.rstrip("/")) + f"/api/push/v1/{token}")

    def push_form() -> tuple[dict, str]:
        values: dict[str, Any] = {"name": clean_text(request.form.get("name", ""), 48),
                                  "interval": form_int("interval", 3600, 30 * 86400),
                                  "grace": form_int("grace_minutes", 5, 2880) * 60}
        if not values["name"]:
            return values, "Give the check a name, e.g. the backup plan."
        if values["interval"] not in PUSH_INTERVALS:
            return values, "Choose how often it runs from the list."
        return values, ""

    def render_push_form(hb: dict, error: str = "", code: int = 200):
        if error:
            flash(error, "error")
        return render_template("push_form.html", hb=hb, intervals=PUSH_INTERVALS), code

    @app.get("/status/push/new")
    def push_new():
        return render_push_form({"name": "", "interval": 86400, "grace": 7200})

    @app.post("/status/push/new")
    def push_create():
        values, error = push_form()
        if not error and db.one("SELECT COUNT(*) AS n FROM heartbeats")["n"] >= MAX_HEARTBEATS:
            error = f"mimamori keeps at most {MAX_HEARTBEATS} push checks."
        if error:
            return render_push_form(values, error, 400)
        token, digest = new_push_token()
        now = int(time.time())
        heartbeat_id = db.execute(
            "INSERT INTO heartbeats (name, token_hash, interval, grace, created, armed) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (values["name"], digest, values["interval"], values["grace"], now, now)).lastrowid
        log.info("Push check %s added", values["name"])
        return render_push_url(get_heartbeat(heartbeat_id), token)

    @app.get("/status/push/<int:heartbeat_id>")
    def push_page(heartbeat_id: int):
        hb = heartbeat_view(get_heartbeat(heartbeat_id), int(time.time()))
        return render_template(
            "push.html", hb=hb,
            pings=db.all("SELECT * FROM heartbeat_pings WHERE heartbeat_id = ? "
                         "ORDER BY ts DESC LIMIT 50", (heartbeat_id,)),
            alerts=db.all("SELECT * FROM alerts WHERE heartbeat_id = ? ORDER BY ts DESC, "
                          "id DESC LIMIT 10", (heartbeat_id,)),
            refresh=True, refresh_every=30)

    @app.get("/status/push/<int:heartbeat_id>/edit")
    def push_edit(heartbeat_id: int):
        return render_push_form(get_heartbeat(heartbeat_id))

    @app.post("/status/push/<int:heartbeat_id>/edit")
    def push_save(heartbeat_id: int):
        get_heartbeat(heartbeat_id)
        values, error = push_form()
        if error:
            return render_push_form(dict(values, id=heartbeat_id), error, 400)
        db.execute("UPDATE heartbeats SET name = ?, interval = ?, grace = ? WHERE id = ?",
                   (values["name"], values["interval"], values["grace"], heartbeat_id))
        flash("Check saved.")
        return redirect(url_for("push_page", heartbeat_id=heartbeat_id))

    @app.post("/status/push/<int:heartbeat_id>/url")
    def push_new_url(heartbeat_id: int):
        hb = get_heartbeat(heartbeat_id)
        token, digest = new_push_token()
        db.execute("UPDATE heartbeats SET token_hash = ? WHERE id = ?", (digest, heartbeat_id))
        log.info("New push URL for %s", hb["name"])
        return render_push_url(hb, token)

    @app.post("/status/push/<int:heartbeat_id>/pause")
    def push_pause(heartbeat_id: int):
        hb = get_heartbeat(heartbeat_id)
        if hb["paused"]:  # the deadline counts from now, not from before the pause
            db.execute("UPDATE heartbeats SET paused = 0, armed = ?, status = CASE WHEN "
                       "status = 'late' THEN 'new' ELSE status END WHERE id = ?",
                       (int(time.time()), heartbeat_id))
        else:
            db.execute("UPDATE heartbeats SET paused = 1 WHERE id = ?", (heartbeat_id,))
        flash("Watching again." if hb["paused"] else
              "Paused: pings are still recorded, but nothing is overdue and no alerts are sent.")
        return redirect(url_for("push_page", heartbeat_id=heartbeat_id))

    @app.post("/status/push/<int:heartbeat_id>/mute")
    def push_mute(heartbeat_id: int):
        hb = get_heartbeat(heartbeat_id)
        db.execute("UPDATE heartbeats SET muted = ? WHERE id = ?",
                   (0 if hb["muted"] else 1, heartbeat_id))
        flash("Alerts unmuted." if hb["muted"] else
              "Alerts muted. They still show up here, but no notifications are sent.")
        return redirect(url_for("push_page", heartbeat_id=heartbeat_id))

    @app.post("/status/push/<int:heartbeat_id>/delete")
    def push_delete(heartbeat_id: int):
        hb = get_heartbeat(heartbeat_id)
        db.execute("DELETE FROM heartbeats WHERE id = ?", (heartbeat_id,))
        log.info("Push check %s removed", hb["name"])
        flash(f"{hb['name']} and its history were removed. Its URL no longer works.")
        return redirect(url_for("status_page"))

    @app.get("/status/<int:monitor_id>")
    def monitor_page(monitor_id: int):
        now = int(time.time())
        m = monitor_view(get_monitor(monitor_id), now)
        days = status_ranges.get(request.args.get("range", "1"), 1)
        since = now - days * DAY
        # 24 hours: every check; longer ranges: per hour, with the average response time
        history = monitor_history(db, monitor_id, since, hourly=days > 1)
        last = db.all("SELECT ts, ok, ms FROM monitor_samples WHERE monitor_id = ? "
                      "ORDER BY ts DESC LIMIT ?", (monitor_id, beat_count))
        checks = sum(h["checks"] for h in history)
        ms_count = sum(h["ms_count"] for h in history)
        return render_template(
            "monitor.html", m=m, range_days=days, ranges=status_ranges,
            rt_chart=chart([{"points": [(h["ts"], h["ms_sum"] / h["ms_count"])
                                        for h in history if h["ms_count"]],
                             "cls": "line-ok", "area": True}], since, now, tz, ymin=0,
                           width=640, height=180),
            strip=availability(history, since, now), beats=beats(last[::-1]),
            uptime=uptimes((1, 7, 30, 90), monitor_id).get(monitor_id, {}),
            stats={"checks": checks, "failed": checks - sum(h["ok"] for h in history),
                   "avg": round(sum(h["ms_sum"] for h in history) / ms_count)
                   if ms_count else None,
                   "max": max((h["ms_max"] for h in history if h["ms_count"]), default=None),
                   "hourly": days > 1},
            alerts=db.all("SELECT * FROM alerts WHERE monitor_id = ? ORDER BY ts DESC, id DESC "
                          "LIMIT 10", (monitor_id,)),
            refresh=True, refresh_every=30)

    def monitor_form() -> tuple[dict, str]:
        """The fields of the add/edit form, and an error message for the form ("" if none)."""
        f = request.form
        kind = f.get("kind", "") if f.get("kind", "") in MONITOR_KINDS else "http"
        values: dict[str, Any] = {
            "name": clean_text(f.get("name", ""), 48), "kind": kind,
            "target": f.get("target", "").strip()[:MAX_URL], "port": None,
            "expect": f.get("expect", "").strip()[:100] or "200-399",
            "check_tls": 1 if f.get("check_tls") else 0,
            "tls_warn_days": form_int("tls_warn_days", 1, 90),
            "interval": form_int("interval", 30, 3600), "timeout": form_int("timeout", 1, 30),
            "failures": form_int("failures", 1, 10)}
        try:
            if not values["name"]:
                raise ValueError("Give the check a name.")
            if values["interval"] not in MONITOR_INTERVALS:
                raise ValueError("Choose how often to check from the list.")
            if kind == "http":
                values["target"] = check_url(values["target"])
                values["expect"] = parse_expect(values["expect"])
            else:
                values["target"] = check_host(values["target"][:260])
                values["expect"] = "200-399"  # only HTTP has status codes
            if kind == "tcp":
                raw = f.get("port", "").strip()
                if not raw.isdigit() or not 1 <= int(raw) <= 65535:
                    raise ValueError("A TCP check needs a port between 1 and 65535.")
                values["port"] = int(raw)
        except ValueError as exc:
            return values, str(exc)
        return values, ""

    def render_monitor_form(m: dict, error: str = "", code: int = 200):
        if error:
            flash(error, "error")
        return render_template("monitor_form.html", m=m, kinds=MONITOR_KINDS,
                               intervals=MONITOR_INTERVALS), code

    @app.get("/status/new")
    def monitor_new():
        return render_monitor_form({"name": "", "kind": "http", "target": "", "port": None,
                                    "expect": "200-399", "check_tls": 1, "tls_warn_days": 14,
                                    "interval": 60, "timeout": 10, "failures": 2})

    @app.post("/status/new")
    def monitor_create():
        values, error = monitor_form()
        if not error and db.one("SELECT COUNT(*) AS n FROM monitors")["n"] >= MAX_MONITORS:
            error = f"mimamori checks at most {MAX_MONITORS} sites and services."
        if error:
            return render_monitor_form(values, error, 400)
        monitor_id = db.execute(
            "INSERT INTO monitors (name, kind, target, port, expect, check_tls, tls_warn_days, "
            "interval, timeout, failures, created) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (values["name"], values["kind"], values["target"], values["port"],
             values["expect"], values["check_tls"], values["tls_warn_days"],
             values["interval"], values["timeout"], values["failures"],
             int(time.time()))).lastrowid
        log.info("Status check %s added", values["name"])
        monitor.check_monitor_soon(monitor_id)
        flash(f"{values['name']} is checked now and then every "
              f"{MONITOR_INTERVALS[values['interval']]}.")
        return redirect(url_for("monitor_page", monitor_id=monitor_id))

    @app.get("/status/<int:monitor_id>/edit")
    def monitor_edit(monitor_id: int):
        return render_monitor_form(get_monitor(monitor_id))

    @app.post("/status/<int:monitor_id>/edit")
    def monitor_save(monitor_id: int):
        old = get_monitor(monitor_id)
        values, error = monitor_form()
        if error:
            return render_monitor_form(dict(values, id=monitor_id), error, 400)
        # Something else is checked now: start over, without "back up" or "renewed" alerts
        fresh = any(old[k] != values[k] for k in ("kind", "target", "port", "check_tls"))
        with db.transaction() as conn:
            conn.execute(
                "UPDATE monitors SET name = ?, kind = ?, target = ?, port = ?, expect = ?, "
                "check_tls = ?, tls_warn_days = ?, interval = ?, timeout = ?, failures = ? "
                "WHERE id = ?",
                (values["name"], values["kind"], values["target"], values["port"],
                 values["expect"], values["check_tls"], values["tls_warn_days"],
                 values["interval"], values["timeout"], values["failures"], monitor_id))
            if fresh:
                conn.execute("UPDATE monitors SET status = 'pending', fail_count = 0, "
                             "last_change = NULL, tls_expires = NULL, tls_level = '' "
                             "WHERE id = ?", (monitor_id,))
        monitor.check_monitor_soon(monitor_id)
        flash("Check saved.")
        return redirect(url_for("monitor_page", monitor_id=monitor_id))

    @app.post("/status/<int:monitor_id>/check")
    def monitor_check(monitor_id: int):
        get_monitor(monitor_id)
        monitor.check_monitor_soon(monitor_id)
        flash("Checking now. The result shows up within a few seconds.")
        return redirect(url_for("monitor_page", monitor_id=monitor_id))

    @app.post("/status/<int:monitor_id>/pause")
    def monitor_pause(monitor_id: int):
        m = get_monitor(monitor_id)
        db.execute("UPDATE monitors SET paused = ?, fail_count = 0 WHERE id = ?",
                   (0 if m["paused"] else 1, monitor_id))
        if m["paused"]:
            monitor.check_monitor_soon(monitor_id)
        flash("Checks resumed." if m["paused"] else
              "Paused: it is not checked until you resume it.")
        return redirect(url_for("monitor_page", monitor_id=monitor_id))

    @app.post("/status/<int:monitor_id>/mute")
    def monitor_mute(monitor_id: int):
        m = get_monitor(monitor_id)
        db.execute("UPDATE monitors SET muted = ? WHERE id = ?",
                   (0 if m["muted"] else 1, monitor_id))
        flash("Alerts unmuted." if m["muted"] else
              "Alerts muted. They still show up here, but no notifications are sent.")
        return redirect(url_for("monitor_page", monitor_id=monitor_id))

    @app.post("/status/<int:monitor_id>/delete")
    def monitor_delete(monitor_id: int):
        m = get_monitor(monitor_id)
        db.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))
        log.info("Status check %s removed", m["name"])
        flash(f"{m['name']} and its history were removed.")
        return redirect(url_for("status_page"))

    # Docker images --------------------------------------------------------
    def image_update_text(img: dict) -> str:
        if img["track"] == "digest":
            return f"{img['name']}: the tag {img['version']} points to a new image"
        return f"{img['name']}: update from {img['version']} to {img['latest']} available"

    def get_image(image_id: int) -> dict:
        row = db.one("SELECT * FROM images WHERE id = ?", (image_id,))
        if row is None:
            abort(404)
        return dict(row)

    def image_view(img: dict) -> dict:
        img["display"] = image_display(img["image"])
        img["newer"] = json.loads(img["newer"])
        img["track_label"] = IMAGE_TRACKS.get(img["track"], img["track"])
        img["checking"] = monitor.image_checking(img["id"])
        img["state"] = ("error" if img["error"] else "available" if img["latest"]
                        else "pending" if img["checked"] is None else "current")
        return img

    @app.get("/docker")
    def docker_page():
        images = [image_view(dict(r)) for r in db.all(
            "SELECT * FROM images ORDER BY name COLLATE NOCASE")]
        order = {"available": 0, "error": 1, "pending": 2, "current": 3}
        images.sort(key=lambda i: order[i["state"]])
        counts = {s: sum(1 for i in images if i["state"] == s) for s in order}
        hours = int(monitor.setting("docker_check_hours"))
        return render_template(
            "docker.html", images=images, counts=counts, hours=hours,
            check_time=monitor.setting("docker_check_time"), tz_name=str(tz),
            check_hours=IMAGE_CHECK_HOURS, update_text=image_update_text,
            # While a check waits or runs, so its result shows up by itself
            refresh=any(i["checking"] or i["checked"] is None for i in images))

    def image_form() -> tuple[dict, str]:
        """The fields of the add/edit form, and an error message for the form ("" if none)."""
        f = request.form
        values: dict[str, Any] = {
            "name": clean_text(f.get("name", ""), 48),
            "image": f.get("image", "").strip()[:255],
            "version": f.get("version", "").strip()[:128],
            "track": f.get("track", "") if f.get("track", "") in IMAGE_TRACKS else "stable",
            "location": clean_text(f.get("location", "").strip(), 200)}
        try:
            image, tag = parse_image(values["image"])
            version = values["version"] or tag
            if tag and values["version"] and tag != values["version"]:
                raise ValueError(f"The image ends in :{tag}, but the version says "
                                 f"{values['version']}. Enter the version once.")
            if not version:
                raise ValueError("Enter the version you run, e.g. 1.27.2, or a tag like latest.")
            if not IMAGE_TAG.match(version):
                raise ValueError("The version may only contain letters, digits, dots, dashes "
                                 "and underscores, like 1.27.2 or latest.")
            if values["track"] != "digest" and parse_version_tag(version) is None:
                raise ValueError(f"{version} is not a version number. For a tag like latest "
                                 "or beta, choose \"This tag\" under What counts as an update.")
            values.update(image=image, version=version)
            if not values["name"]:
                values["name"] = clean_text(image.rsplit("/", 1)[-1], 48)
        except ValueError as exc:
            return values, str(exc)
        return values, ""

    def render_image_form(img: dict, error: str = "", code: int = 200):
        if error:
            flash(error, "error")
        if not img.get("_typed"):  # stored names are shown as you would type them
            img = dict(img, image=image_display(img["image"]))
        return render_template("docker_form.html", i=img, tracks=IMAGE_TRACKS), code

    @app.get("/docker/new")
    def image_new():
        return render_image_form({"name": "", "image": "", "version": "", "track": "stable",
                                  "location": ""})

    @app.post("/docker/new")
    def image_create():
        values, error = image_form()
        if not error and db.one("SELECT COUNT(*) AS n FROM images")["n"] >= MAX_IMAGES:
            error = f"mimamori watches at most {MAX_IMAGES} images."
        if error:
            return render_image_form(dict(values, _typed=True), error, 400)
        image_id = db.execute(
            "INSERT INTO images (name, image, version, track, location, created) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (values["name"], values["image"], values["version"], values["track"],
             values["location"], int(time.time()))).lastrowid
        log.info("Docker image %s added", values["name"])
        monitor.check_image_soon(image_id)
        flash(f"{values['name']} is checked now.")
        return redirect(url_for("docker_page") + f"#image-{image_id}")

    @app.get("/docker/<int:image_id>/edit")
    def image_edit(image_id: int):
        return render_image_form(get_image(image_id))

    @app.post("/docker/<int:image_id>/edit")
    def image_save(image_id: int):
        old = get_image(image_id)
        values, error = image_form()
        if error:
            return render_image_form(dict(values, id=image_id, _typed=True), error, 400)
        with db.transaction() as conn:
            conn.execute("UPDATE images SET name = ?, image = ?, version = ?, track = ?, "
                         "location = ? WHERE id = ?",
                         (values["name"], values["image"], values["version"], values["track"],
                          values["location"], image_id))
            if any(old[k] != values[k] for k in ("image", "version", "track")):
                # Something else is watched now: start over
                conn.execute("UPDATE images SET digest = '', latest = '', newer = '[]', "
                             "found = NULL, error = '', checked = NULL WHERE id = ?", (image_id,))
        monitor.check_image_soon(image_id)
        flash("Image saved.")
        return redirect(url_for("docker_page") + f"#image-{image_id}")

    @app.post("/docker/<int:image_id>/check")
    def image_check(image_id: int):
        get_image(image_id)
        monitor.check_image_soon(image_id)
        flash("Checking now. The result shows up within a few seconds.")
        return redirect(url_for("docker_page") + f"#image-{image_id}")

    @app.post("/docker/check")
    def images_check():
        for row in db.all("SELECT id FROM images"):
            monitor.check_image_soon(row["id"])
        flash("Checking all images now. The results show up within a minute.")
        return redirect(url_for("docker_page"))

    @app.post("/docker/<int:image_id>/confirm")
    def image_confirm(image_id: int):
        img = get_image(image_id)
        version = request.form.get("version", "").strip()[:128]
        if not monitor.confirm_image(image_id, version):
            flash("Nothing to confirm: the newer version is no longer listed. Check again "
                  "or set the version under Edit.", "error")
            return redirect(url_for("docker_page") + f"#image-{image_id}")
        log.info("Docker image %s updated", img["name"])
        new = get_image(image_id)
        flash(f"{img['name']}: noted that you run the new image of {img['version']}."
              if img["track"] == "digest" else f"{img['name']}: noted that you run {version}."
              + (f" {new['latest']} is newer still." if new["latest"] else ""))
        monitor.check_image_soon(image_id)
        return redirect(url_for("docker_page") + f"#image-{image_id}")

    @app.post("/docker/<int:image_id>/mute")
    def image_mute(image_id: int):
        img = get_image(image_id)
        db.execute("UPDATE images SET muted = ? WHERE id = ?",
                   (0 if img["muted"] else 1, image_id))
        flash("Notifications for this image are on again." if img["muted"] else
              "Muted: new versions still show up here, but no notifications are sent.")
        return redirect(url_for("docker_page") + f"#image-{image_id}")

    @app.post("/docker/<int:image_id>/delete")
    def image_delete(image_id: int):
        img = get_image(image_id)
        db.execute("DELETE FROM images WHERE id = ?", (image_id,))
        log.info("Docker image %s removed", img["name"])
        flash(f"{img['name']} is no longer watched.")
        return redirect(url_for("docker_page"))

    @app.post("/docker/settings")
    def docker_settings():
        hours = form_int("docker_check_hours", 0, 24)
        if hours not in IMAGE_CHECK_HOURS:
            abort(400, "Choose how often to check from the list.")
        t = request.form.get("docker_check_time", "").strip()
        if t and not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", t):
            abort(400, "The time must look like 04:00, or stay empty")
        db.set_setting("docker_check_hours", hours)
        db.set_setting("docker_check_time", t)
        flash(f"Docker images are checked {IMAGE_CHECK_HOURS[hours]}"
              + (f" at {t}." if hours == 24 and t else "."))
        return redirect(url_for("docker_page") + "#docker-settings")

    @app.get("/report")
    def report_page():
        return render_template(
            "report.html", r=build_report(monitor), enabled=monitor.setting("report_enabled"),
            next_time=monitor.next_report_time(), channels=monitor.report_channels(),
            last_sent=int(monitor.setting("report_delivered")))

    @app.post("/report/send")
    def report_send():
        if monitor.report_channels():
            monitor.send_report()
            flash("The weekly report is on its way.")
        elif monitor.notifier.configured():
            flash("No channel is set to get the weekly report (Settings → Notifications).", "error")
        else:
            flash("No notification channel is configured.", "error")
        return redirect(url_for("report_page"))

    @app.post("/check-now")
    def check_now():
        monitor.request_scan()
        flash("Agents will check their drives within a minute.")
        back = request.form.get("back", "")
        return redirect(back if LOCAL_PATH.match(back) else url_for("drives_page"))

    @app.post("/notify/test")
    def notify_test():
        if monitor.notifier.configured():
            monitor.notifier.send(make_event(
                "test", "ok", "Test notification",
                "If you can read this, mimamori can reach you here.",
                fields={"Sent from": "Settings"}))
            flash("Test notification sent to " + ", ".join(monitor.notifier.configured()) + ".")
        else:
            flash("No notification channel is configured. See secrets.env.example.", "error")
        return redirect(url_for("settings") + "#notifications")

    # settings -------------------------------------------------------------
    @app.get("/settings")
    def settings():
        agents = [dict(a) for a in db.all(
            "SELECT a.*, (SELECT COUNT(*) FROM drives d WHERE d.agent_id = a.id) AS drive_count "
            "FROM agents a ORDER BY name COLLATE NOCASE")]
        for a in agents:
            a["online"] = agent_is_online(a)
        return render_template(
            "settings.html", agents=agents, s={k: monitor.setting(k) for k in (
                "scan_interval_minutes", "agent_offline_minutes", "growth_window_days",
                "report_enabled", "report_weekday", "report_time", "fs_warn_percent",
                "fs_crit_percent")},
            thresholds=monitor.thresholds_for(None), kinds=KINDS, counters=COUNTERS,
            growth_choices=GROWTH_CHOICES, channels=monitor.notifier.channels(),
            weekdays=WEEKDAYS, tz_name=str(tz), rules=monitor.notify_rules(),
            topics=NOTIFY_TOPICS, updates_enabled=monitor.setting("updates_check_enabled"),
            updates_time=monitor.setting("updates_check_time"),
            api_tokens=db.all("SELECT id, name, created, last_used FROM api_tokens "
                              "ORDER BY name COLLATE NOCASE"))

    @app.post("/settings/api-tokens")
    def api_token_create():
        name = clean_text(request.form.get("name", ""), 48)
        if not name:
            abort(400, "The token needs a name, e.g. Home Assistant.")
        if db.one("SELECT COUNT(*) AS n FROM api_tokens")["n"] >= 50:
            abort(400, "There are 50 API tokens already. Revoke one you no longer use.")
        token, token_hash = new_api_token()
        db.execute("INSERT INTO api_tokens (name, token_hash, created) VALUES (?, ?, ?)",
                   (name, token_hash, int(time.time())))
        log.info("API token %s created", name)
        # Shown once: the server keeps only a hash of the token
        return render_template("api_token.html", name=name, token=token,
                               server_url=cfg.public_url or request.host_url.rstrip("/"))

    @app.post("/settings/api-tokens/<int:token_id>/delete")
    def api_token_delete(token_id: int):
        row = db.one("SELECT name FROM api_tokens WHERE id = ?", (token_id,))
        if row is None:
            abort(404)
        db.execute("DELETE FROM api_tokens WHERE id = ?", (token_id,))
        log.info("API token %s revoked", row["name"])
        flash(f"API token {row['name']} revoked. Whatever used it has no access any more.")
        return redirect(url_for("settings") + "#api")

    @app.post("/settings/notifications")
    def settings_notifications():
        db.set_setting("notify_rules", {c: {t: bool(request.form.get(f"{c}:{t}"))
                                            for t in NOTIFY_TOPICS} for c in CHANNELS})
        flash("Notification choices saved.")
        return redirect(url_for("settings") + "#notifications")

    @app.post("/settings/updates")
    def settings_updates():
        t = request.form.get("updates_check_time", "").strip()
        if t and not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", t):
            abort(400, "The time must look like 03:00, or stay empty for every 12 hours")
        db.set_setting("updates_check_time", t)
        db.set_setting("updates_check_enabled", bool(request.form.get("updates_check_enabled")))
        flash("Update check turned on." if request.form.get("updates_check_enabled")
              else "Update check turned off.")
        return redirect(url_for("settings") + "#updates")

    @app.post("/settings/general")
    def settings_general():
        db.set_setting("scan_interval_minutes", form_int("scan_interval_minutes", 5, 1440))
        db.set_setting("agent_offline_minutes", form_int("agent_offline_minutes", 3, 1440))
        db.set_setting("growth_window_days", form_int("growth_window_days", 1, 90))
        fs_warn, fs_crit = form_int("fs_warn_percent", 50, 99), form_int("fs_crit_percent", 51, 100)
        if fs_warn >= fs_crit:
            abort(400, "\"Filling up\" must be below \"almost full\"")
        db.set_setting("fs_warn_percent", fs_warn)
        db.set_setting("fs_crit_percent", fs_crit)
        monitor.reevaluate_all()
        flash("Settings saved.")
        return redirect(url_for("settings") + "#checks")

    @app.post("/settings/thresholds")
    def settings_thresholds():
        db.set_setting("thresholds", {} if request.form.get("reset") else threshold_form(KINDS))
        monitor.reevaluate_all()
        flash("Global thresholds saved.")
        return redirect(url_for("settings") + "#thresholds")

    @app.post("/settings/report")
    def settings_report():
        t = request.form.get("report_time", "")
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$", t):
            abort(400, "The time must look like 09:00")
        db.set_setting("report_enabled", bool(request.form.get("report_enabled")))
        db.set_setting("report_weekday", form_int("report_weekday", 0, 6))
        db.set_setting("report_time", t)
        flash("Weekly report schedule saved.")
        return redirect(url_for("settings") + "#report")

    def agent_name_form() -> tuple[str, str]:
        name = clean_text(request.form.get("name", ""), 48)
        if not name:
            abort(400, "The agent needs a name.")
        return name, clean_text(request.form.get("location", ""), 48)

    def get_agent(agent_id: str) -> dict:
        row = db.one("SELECT * FROM agents WHERE id = ?", (agent_id,)) \
            if AGENT_ID.match(agent_id) else None
        if row is None:
            abort(404)
        return dict(row)

    def render_token(agent_id: str, token: str):
        # Shown once: the server keeps only the agent's public key
        return render_template("agent_token.html", agent=get_agent(agent_id), token=token,
                               image=AGENT_IMAGE,
                               server_url=cfg.public_url or request.host_url.rstrip("/"))

    @app.post("/agents")
    def agent_create():
        name, location = agent_name_form()
        agent_id = secrets.token_hex(6)
        token, public = server_keys.new_agent_key(agent_id)
        db.execute("INSERT INTO agents (id, name, location, public_key, created_at) "
                   "VALUES (?, ?, ?, ?, ?)", (agent_id, name, location, public, int(time.time())))
        log.info("Agent %s added", name)
        return render_token(agent_id, token)

    @app.post("/agents/<agent_id>/token")
    def agent_token(agent_id: str):
        agent = get_agent(agent_id)
        token, public = server_keys.new_agent_key(agent["id"])
        db.execute("UPDATE agents SET public_key = ?, last_message = 0 WHERE id = ?",
                   (public, agent["id"]))
        log.info("New key for agent %s", agent["name"])
        return render_token(agent["id"], token)

    @app.post("/agents/<agent_id>/edit")
    def agent_edit(agent_id: str):
        agent = get_agent(agent_id)
        name, location = agent_name_form()
        db.execute("UPDATE agents SET name = ?, location = ? WHERE id = ?",
                   (name, location, agent["id"]))
        flash("Agent saved.")
        return redirect(url_for("settings") + "#agents")

    @app.post("/agents/<agent_id>/delete")
    def agent_delete(agent_id: str):
        agent = get_agent(agent_id)
        db.execute("DELETE FROM agents WHERE id = ?", (agent["id"],))
        log.info("Agent %s removed", agent["name"])
        flash(f"Agent {agent['name']} and the history of its drives were removed.")
        return redirect(url_for("settings") + "#agents")

    if started:
        monitor.start()
        channels = monitor.notifier.configured()
        log.info("mimamori %s started, notifications: %s", VERSION,
                 ", ".join(channels) if channels else "none configured")
    return app


def health() -> int:
    """Container health check: does the server answer on its port?"""
    try:
        with urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=5) as resp:
            return 0 if resp.status == 200 else 1
    except OSError:
        return 1


if __name__ == "__main__":
    if sys.argv[1:] == ["health"]:
        sys.exit(health())
    print("usage: python app.py health   (the server runs with gunicorn 'app:create_app()')",
          file=sys.stderr)
    sys.exit(2)
