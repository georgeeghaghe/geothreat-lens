"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

monitor.py: weekly automatic re-scans and alerts (Layer 5)

While the app is running, a background job wakes up every hour. Any vendor whose
latest scan is 7 days old or more is scanned again, one vendor at a time. If the
computer was off, the overdue re-scans run soon after the app starts again.

After each re-scan, and on every hourly check, these alerts are raised:
  score_rise       the business risk rose by more than 10 points since the previous scan
  new_critical     a critical finding appeared that the previous scan did not have
  overdue          an approval condition passed its due date
  renewal_soon     the vendor's renewal date is within 30 days
  renewal_due      the renewal date is reached

Each alert is raised once (deduplicated by a key), stored and shown on the vendor's
Monitoring tab. Email is optional: if an SMTP server is set on the Settings page,
each new alert is also emailed, to the vendor's alert email or the default address.

Privacy: emails carry the vendor domain, scores and finding titles only, never
credentials, addresses of people, or evidence. Nothing is sent anywhere else.
"""

import json
import logging
import os
import smtplib
import ssl
import threading
from datetime import date, datetime, timedelta, timezone
from email.message import EmailMessage

import approvals
import security
from db import repository as repo

log = logging.getLogger(__name__)


def N_(text):
    return text


RESCAN_DAYS = 7
CHECK_EVERY_MINUTES = 60
FIRST_CHECK_AFTER_SECONDS = 120          # let the app finish starting first
STUCK_SCAN_HOURS = 2                     # a "running" scan older than this is ignored

KINDS = {
    "score_rise": N_("Risk score rose"),
    "new_critical": N_("New critical finding"),
    "overdue": N_("Approval condition overdue"),
    "renewal_soon": N_("Renewal due soon"),
    "renewal_due": N_("Renewal date reached"),
}

SECURITY_MODES = ("starttls", "ssl", "none")

_lock = threading.Lock()                 # one check at a time
_state = {"running": False, "last_check": None, "last_result": None}


# ---------------------------------------------------------------- storage

SCHEMA = """
CREATE TABLE IF NOT EXISTS monitor_alerts (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id    INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    kind         TEXT NOT NULL,
    dedupe_key   TEXT NOT NULL UNIQUE,
    text         TEXT NOT NULL,          -- English template, translated when shown
    params       TEXT,                   -- JSON
    created_at   TEXT NOT NULL,
    emailed_at   TEXT,
    email_error  TEXT
);
CREATE INDEX IF NOT EXISTS idx_monitor_alerts_vendor ON monitor_alerts(vendor_id, created_at);
"""


def ensure_tables(conn):
    conn.executescript(SCHEMA)


def _meta(conn, key, default=None):
    row = conn.execute("SELECT value FROM app_meta WHERE key = ?", (key,)).fetchone()
    return row["value"] if row and row["value"] is not None else default


def _set_meta(conn, key, value):
    if value is None:
        conn.execute("DELETE FROM app_meta WHERE key = ?", (key,))
    else:
        conn.execute("INSERT INTO app_meta(key, value) VALUES(?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)))


def _now():
    return datetime.now(timezone.utc)


def _iso(dt):
    return dt.replace(microsecond=0).isoformat()


# ---------------------------------------------------------------- settings

def weekly_enabled(conn):
    return _meta(conn, "monitor.weekly", "1") == "1"


def mail_config(conn):
    """SMTP settings with the real password. For sending only, never for templates.

    Values saved on the Settings page win; .env (SMTP_HOST...) fills the gaps.
    """
    def pick(key, env, default=""):
        return _meta(conn, key) or os.getenv(env, default)

    port = pick("mail.port", "SMTP_PORT", "587")
    try:
        port = int(port)
    except ValueError:
        port = 587
    mode = _meta(conn, "mail.security") or ("ssl" if port == 465 else "starttls")
    return {
        "host": pick("mail.host", "SMTP_HOST"), "port": port,
        "security": mode if mode in SECURITY_MODES else "starttls",
        "user": pick("mail.user", "SMTP_USER"),
        "password": security.decrypt(_meta(conn, "mail.password")) or os.getenv("SMTP_PASSWORD", ""),
        "sender": pick("mail.from", "SMTP_FROM") or pick("mail.user", "SMTP_USER"),
        "to": _meta(conn, "mail.to", ""),
        "lang": _meta(conn, "mail.lang", "en"),
    }


def public_settings(conn):
    cfg = mail_config(conn)
    stored = _meta(conn, "mail.password")
    return {
        "weekly": weekly_enabled(conn),
        "host": cfg["host"], "port": cfg["port"], "security": cfg["security"], "user": cfg["user"],
        "sender": _meta(conn, "mail.from") or os.getenv("SMTP_FROM", ""),
        "to": cfg["to"], "lang": cfg["lang"],
        "password_set": bool(cfg["password"]),
        "password_unreadable": bool(stored and not security.decrypt(stored)),
        "email_ready": email_ready(cfg),
        "last_check": _meta(conn, "monitor.last_check"),
        "last_result": _meta(conn, "monitor.last_result"),
    }


def email_ready(cfg):
    return bool(cfg["host"] and cfg["sender"])


def _clean_email(value):
    value = (value or "").strip()
    if not value:
        return ""
    if "@" not in value or len(value) > 254 or any(c in value for c in "\r\n,; <>"):
        raise ValueError("email")
    return value


def save_settings(conn, form):
    """Save the Settings page form. Raises ValueError("email") or ValueError("port") on bad input."""
    to = _clean_email(form.get("mail_to"))
    sender = _clean_email(form.get("mail_from"))
    host = (form.get("mail_host") or "").strip()[:200]
    if any(c in host for c in " /\\:@\r\n"):
        raise ValueError("host")
    port = (form.get("mail_port") or "").strip()
    if port and (not port.isdigit() or not 0 < int(port) < 65536):
        raise ValueError("port")
    mode = form.get("mail_security") if form.get("mail_security") in SECURITY_MODES else "starttls"

    _set_meta(conn, "monitor.weekly", "1" if form.get("weekly") == "1" else "0")
    _set_meta(conn, "mail.host", host or None)
    _set_meta(conn, "mail.port", port or None)
    _set_meta(conn, "mail.security", mode)
    _set_meta(conn, "mail.user", (form.get("mail_user") or "").strip()[:200] or None)
    _set_meta(conn, "mail.from", sender or None)
    _set_meta(conn, "mail.to", to or None)
    _set_meta(conn, "mail.lang", "fr" if form.get("mail_lang") == "fr" else "en")
    if form.get("mail_password_clear") == "1":
        _set_meta(conn, "mail.password", None)
    elif (form.get("mail_password") or "").strip():
        _set_meta(conn, "mail.password", security.encrypt(form["mail_password"].strip()[:200]))


def encrypt_saved_password(conn):
    value = _meta(conn, "mail.password")
    if value and not security.is_encrypted(value):
        _set_meta(conn, "mail.password", security.encrypt(value))


# ---------------------------------------------------------------- what is due

def due_vendors(conn, now=None):
    """Vendors whose latest completed scan is RESCAN_DAYS old or more, oldest first.

    A vendor with a scan still running (started less than STUCK_SCAN_HOURS ago) is skipped.
    """
    now = now or _now()
    cutoff = (now - timedelta(days=RESCAN_DAYS)).strftime("%Y-%m-%d %H:%M:%S")
    stuck = (now - timedelta(hours=STUCK_SCAN_HOURS)).strftime("%Y-%m-%d %H:%M:%S")
    rows = conn.execute(
        """SELECT v.id, v.domain, v.sector, v.crown_jewels, v.alert_email, MAX(s.scanned_at) AS last
             FROM vendors v JOIN scans s ON s.vendor_id = v.id AND s.status = 'complete'
            WHERE NOT EXISTS (SELECT 1 FROM scans r WHERE r.vendor_id = v.id AND r.status = 'running'
                              AND r.scanned_at > ?)
            GROUP BY v.id HAVING last <= ? ORDER BY last""", (stuck, cutoff)).fetchall()
    return [dict(r) for r in rows]


# ---------------------------------------------------------------- alert rules

def detect(before, after, scan_id=None, approval_state=None, today=None):
    """Alerts for one vendor. before/after are built vendors (repo.get_vendor) or None.

    Returns [{"kind", "key", "text", "params"}]. Only facts already computed by the app
    are used: the score, its critical drivers, and the approval record.
    """
    today = today or date.today()
    out = []
    if before and after and scan_id:
        rise = (after.get("overall") or 0) - (before.get("overall") or 0)
        if rise > repo.ALERT_THRESHOLD:
            out.append({"kind": "score_rise", "key": f"score_rise:{after['id']}:{scan_id}",
                        "text": N_("Business risk rose %(n)s points, from %(old)s to %(new)s."),
                        "params": {"n": rise, "old": before.get("overall"), "new": after.get("overall")}})
        known = {approvals.driver_key(d) for d in before.get("drivers") or []
                 if d.get("floor", 0) >= approvals.CRITICAL_FLOOR}
        for d in after.get("drivers") or []:
            if d.get("floor", 0) < approvals.CRITICAL_FLOOR:
                continue
            k = approvals.driver_key(d)
            if k not in known:
                out.append({"kind": "new_critical", "key": f"new_critical:{after['id']}:{scan_id}:{k}",
                            "text": d["reason"], "params": d.get("params") or {}})

    state = approval_state or {}
    approval = state.get("approval")
    if approval:
        for c in state.get("conditions") or []:
            if c.get("state") == "overdue":
                out.append({"kind": "overdue", "key": f"overdue:{c['id']}:{c.get('due_date')}",
                            "text": N_("Condition \"%(text)s\" was due on %(date)s and is not met."),
                            "params": {"text": c.get("text"), "date": c.get("due_date")}})
        renewal = approval.get("renewal_date")
        if renewal:
            try:
                days = (date.fromisoformat(renewal) - today).days
            except ValueError:
                days = None
            if days is not None and days <= 0:
                out.append({"kind": "renewal_due", "key": f"renewal_due:{approval['id']}:{renewal}",
                            "text": N_("The renewal date (%(date)s) is reached. Review the vendor before renewing."),
                            "params": {"date": renewal}})
            elif days is not None and days <= approvals.RENEWAL_WARNING_DAYS:
                out.append({"kind": "renewal_soon", "key": f"renewal_soon:{approval['id']}:{renewal}",
                            "text": N_("Renewal is due on %(date)s, in %(n)s days."),
                            "params": {"date": renewal, "n": days}})
    return out


def record(conn, vendor_id, alerts):
    """Store alerts not seen before. Returns the new ones with their ids."""
    new = []
    for a in alerts:
        cur = conn.execute(
            "INSERT OR IGNORE INTO monitor_alerts(vendor_id, kind, dedupe_key, text, params, created_at) "
            "VALUES(?, ?, ?, ?, ?, ?)",
            (vendor_id, a["kind"], a["key"], a["text"], json.dumps(a.get("params") or {}), _iso(_now())))
        if cur.rowcount:
            new.append({**a, "id": cur.lastrowid})
    return new


def list_alerts(conn, vendor_id, limit=20):
    rows = conn.execute("SELECT * FROM monitor_alerts WHERE vendor_id = ? ORDER BY created_at DESC, id DESC LIMIT ?",
                        (vendor_id, limit)).fetchall()
    out = []
    for r in rows:
        d = dict(r)
        d["params"] = json.loads(d["params"] or "{}")
        out.append(d)
    return out


def recent_count(conn, days=7):
    since = _iso(_now() - timedelta(days=days))
    return conn.execute("SELECT COUNT(*) FROM monitor_alerts WHERE created_at >= ?", (since,)).fetchone()[0]


# ---------------------------------------------------------------- email

EMAIL_SUBJECT = N_("GeoThreatLens alert: %(domain)s")
EMAIL_INTRO = N_("GeoThreatLens found changes that need your attention for %(domain)s:")
EMAIL_LINK = N_("Open the vendor in GeoThreatLens to see the evidence: %(link)s")
EMAIL_FOOTER = N_("This email was sent by GeoThreatLens running on your own computer. "
                  "Change or turn off alerts on its Settings page.")


def compose(domain, alerts, link, gettext=lambda s: s):
    """Subject and plain-text body for one vendor's new alerts."""
    t = gettext
    subject = t(EMAIL_SUBJECT) % {"domain": domain}
    lines = [t(EMAIL_INTRO) % {"domain": domain}, ""]
    for a in alerts:
        text = t(a["text"])
        try:
            text = text % (a.get("params") or {})
        except (KeyError, TypeError, ValueError):
            pass
        lines.append(f"- {t(KINDS.get(a['kind'], a['kind']))}: {text}")
    lines += ["", t(EMAIL_LINK) % {"link": link}, "", t(EMAIL_FOOTER)]
    return subject, "\n".join(lines)


def send(cfg, to, subject, body, timeout=20):
    """Send one plain-text email. Raises on failure."""
    if not email_ready(cfg):
        raise ValueError("Email is not set up")
    to = _clean_email(to)
    if not to:
        raise ValueError("No recipient")
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, cfg["sender"], to
    msg.set_content(body)
    context = ssl.create_default_context()
    if cfg["security"] == "ssl":
        server = smtplib.SMTP_SSL(cfg["host"], cfg["port"], timeout=timeout, context=context)
    else:
        server = smtplib.SMTP(cfg["host"], cfg["port"], timeout=timeout)
    with server:
        if cfg["security"] == "starttls":
            server.starttls(context=context)
        if cfg["user"] and cfg["password"]:
            server.login(cfg["user"], cfg["password"])
        server.send_message(msg)


def deliver(conn, vendor, new_alerts, base_url, gettext=lambda s: s, sender=send):
    """Email the new alerts of one vendor if email is set up. Records the outcome on each alert."""
    if not new_alerts:
        return None
    cfg = mail_config(conn)
    to = vendor.get("alert_email") or cfg["to"]
    if not email_ready(cfg) or not to:
        return None
    subject, body = compose(vendor["domain"], new_alerts, f"{base_url}/vendors/{vendor['id']}/monitoring", gettext)
    ids = [a["id"] for a in new_alerts]
    marks = ",".join("?" * len(ids))
    try:
        sender(cfg, to, subject, body)
    except Exception as e:  # noqa: BLE001  any SMTP or network failure is recorded, never raised
        error = f"{type(e).__name__}: {e}"[:300]
        conn.execute(f"UPDATE monitor_alerts SET email_error = ? WHERE id IN ({marks})", [error] + ids)  # nosec B608
        return False
    conn.execute(f"UPDATE monitor_alerts SET emailed_at = ?, email_error = NULL WHERE id IN ({marks})",  # nosec B608
                 [_iso(_now())] + ids)
    return True


# ---------------------------------------------------------------- the check

def _latest_scan_id(conn, vendor_id):
    row = conn.execute("SELECT id FROM scans WHERE vendor_id = ? AND status = 'complete' "
                       "ORDER BY scanned_at DESC, id DESC LIMIT 1", (vendor_id,)).fetchone()
    return row["id"] if row else None


def check_vendor(conn, vendor_id, before=None, scan_id=None, today=None):
    """Raise and store the alerts for one vendor. Returns (vendor, new alerts)."""
    after = repo.get_vendor(conn, vendor_id)
    if not after:
        return None, []
    state = approvals.refresh(conn, after, repo.latest_dimensions(conn, vendor_id), today)
    alerts = detect(before, after, scan_id, state, today)
    return after, record(conn, vendor_id, alerts)


def run_check(db_path, rescan, base_url, gettext=lambda s: s, force=False, sender=send):
    """One monitoring pass: re-scan due vendors, then raise and email alerts for every vendor.

    rescan(vendor_row) runs one scan to completion and returns its scan id (or None).
    force=True re-scans every vendor now (the "Run now" button).
    Returns a short summary dict.
    """
    if not _lock.acquire(blocking=False):
        return {"busy": True}
    _state["running"] = True
    summary = {"rescanned": 0, "alerts": 0, "emailed": 0, "email_failed": 0}
    try:
        with repo.connect(db_path) as conn:
            ensure_tables(conn)
            weekly = weekly_enabled(conn)
            if force:
                due = [dict(r) for r in conn.execute(
                    "SELECT id, domain, sector, crown_jewels, alert_email FROM vendors ORDER BY id").fetchall()]
            else:
                due = due_vendors(conn) if weekly else []
            vendor_ids = [r["id"] for r in conn.execute("SELECT id FROM vendors").fetchall()]

        rescanned = {}
        for row in due:
            with repo.connect(db_path) as conn:
                before = repo.get_vendor(conn, row["id"])
            try:
                scan_id = rescan(row)
            except Exception:  # noqa: BLE001  one failed vendor must not stop the others
                log.exception("weekly re-scan failed for %s", row.get("domain"))
                scan_id = None
            if scan_id:
                rescanned[row["id"]] = (before, scan_id)
                summary["rescanned"] += 1

        for vid in vendor_ids:
            with repo.connect(db_path) as conn:
                before, scan_id = rescanned.get(vid, (None, None))
                vendor, new = check_vendor(conn, vid, before, scan_id)
                summary["alerts"] += len(new)
                result = deliver(conn, vendor, new, base_url, gettext, sender) if vendor else None
                if result is True:
                    summary["emailed"] += len(new)
                elif result is False:
                    summary["email_failed"] += len(new)

        with repo.connect(db_path) as conn:
            _set_meta(conn, "monitor.last_check", _iso(_now()))
            _set_meta(conn, "monitor.last_result", json.dumps(summary))
        return summary
    finally:
        _state["running"] = False
        _lock.release()


def is_running():
    return _state["running"]


# ---------------------------------------------------------------- scheduler

_scheduler = None


def start(app, rescan, base_url):
    """Start the hourly background check. Called once by main(), never in tests."""
    global _scheduler
    if _scheduler is not None or os.environ.get("GEOTHREAT_OFFLINE") == "1":
        return None
    from apscheduler.schedulers.background import BackgroundScheduler
    from flask_babel import force_locale, gettext

    db_path = app.config["DATABASE_PATH"]

    def job():
        with app.app_context():
            with repo.connect(db_path) as conn:
                lang = _meta(conn, "mail.lang", "en")
            with force_locale(lang):
                try:
                    run_check(db_path, rescan, base_url, gettext)
                except Exception:  # noqa: BLE001  keep the scheduler alive
                    log.exception("monitoring check failed")

    _scheduler = BackgroundScheduler(daemon=True)
    _scheduler.add_job(job, "interval", minutes=CHECK_EVERY_MINUTES, id="monitor",
                       next_run_time=_now() + timedelta(seconds=FIRST_CHECK_AFTER_SECONDS),
                       max_instances=1, coalesce=True)
    _scheduler.start()
    return _scheduler
