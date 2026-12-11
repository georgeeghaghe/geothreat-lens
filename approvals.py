"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

approvals.py: conditional vendor approval (the "Decide" step)

A decision approves a vendor for one USE (the scope), not the vendor in general:
  scope     what data it touches, which environment, what access, how many users
  decision  approved, approved with conditions, or rejected
  why       rationale and the name of the person who decided (no login)
  conditions  fixes the vendor must make, each with a due date

The vendor is flagged "Needs review" automatically when:
  1. the current use goes beyond the approved scope (for example pilot -> production)
  2. the risk rises: score up more than 10 points, or a new critical driver
  3. a condition is overdue
  4. the renewal date is reached

A condition linked to a finding is marked met automatically when a later scan,
whose source ran, no longer observes that finding. Every decision is kept, so the
history shows who approved what, when, why, and whether it still holds.
"""

import json
from datetime import date

import changes


def N_(text):
    """Mark a string for translation; it is translated when shown."""
    return text


# ---------------------------------------------------------------- vocabulary

DATA_CLASSES = ["test", "internal", "personal", "payment"]
ENVIRONMENTS = ["pilot", "staging", "production"]
ACCESS_LEVELS = ["none", "read", "write", "admin"]
DECISIONS = ["approved", "conditional", "rejected"]

LABELS = {
    "test": N_("Test or fake data"), "internal": N_("Internal company data"),
    "personal": N_("Personal data of customers or staff"), "payment": N_("Payment or financial data"),
    "pilot": N_("Pilot"), "staging": N_("Staging"), "production": N_("Production"),
    "none": N_("No access to our systems"), "read": N_("Read-only access"),
    "write": N_("Read and write access"), "admin": N_("Administrator access"),
    "approved": N_("Approved"), "conditional": N_("Approved with conditions"), "rejected": N_("Rejected"),
}

STATUS_LABELS = {
    "none": N_("No decision yet"),
    "approved": N_("Approved"),
    "conditional": N_("Approved with conditions"),
    "rejected": N_("Rejected"),
    "review": N_("Needs review"),
}

SCORE_RISE_LIMIT = 10        # points above the score at decision time
CRITICAL_FLOOR = 70          # drivers at or above this floor count as critical
RENEWAL_WARNING_DAYS = 30


def _rank(order, value):
    return order.index(value) if value in order else -1


# ---------------------------------------------------------------- pure logic

def scope_exceeds(current, approved):
    """Reasons the current use goes beyond the approved scope. Empty list if it does not."""
    if not current or not approved:
        return []
    out = []
    for key, order, text in (
        ("data_class", DATA_CLASSES, N_("Data changed from %(old)s to %(new)s")),
        ("environment", ENVIRONMENTS, N_("Environment changed from %(old)s to %(new)s")),
        ("access", ACCESS_LEVELS, N_("Access changed from %(old)s to %(new)s")),
    ):
        if _rank(order, current.get(key)) > _rank(order, approved.get(key)):
            out.append({"text": text, "params": {"old": LABELS.get(approved.get(key), approved.get(key)),
                                                 "new": LABELS.get(current.get(key), current.get(key))},
                        "translate_params": True})
    cu, au = current.get("users") or 0, approved.get("users") or 0
    if au and cu > au:
        out.append({"text": N_("Users grew from %(old)s to %(new)s"), "params": {"old": au, "new": cu}})
    return out


def driver_key(d):
    """Stable identity of a score driver, to tell whether a critical one is new."""
    return d["reason"] + "|" + json.dumps(d.get("params") or {}, sort_keys=True)


def critical_keys(drivers):
    return sorted({driver_key(d) for d in drivers or [] if d.get("floor", 0) >= CRITICAL_FLOOR})


def condition_state(c, today=None):
    """open, met, waived or overdue."""
    today = today or date.today()
    if c["status"] in ("met", "waived"):
        return c["status"]
    try:
        if c.get("due_date") and date.fromisoformat(c["due_date"]) < today:
            return "overdue"
    except ValueError:
        pass
    return "open"


def evaluate(approval, conditions, current_scope, vendor, today=None):
    """Status of a vendor's latest decision and the reasons it needs review.

    approval:   latest decision dict or None
    conditions: its conditions
    current_scope: how the vendor is used now (may equal the approved scope)
    vendor:     built vendor (needs "overall" and "drivers")
    """
    today = today or date.today()
    if not approval:
        return {"status": "none", "reasons": [], "notes": [], "open": 0, "overdue": 0, "met": 0}

    states = [condition_state(c, today) for c in conditions]
    reasons, notes = [], []

    reasons += scope_exceeds(current_scope, approval)

    rise = (vendor.get("overall") or 0) - (approval.get("score_at_decision") or 0)
    if rise > SCORE_RISE_LIMIT:
        reasons.append({"text": N_("Risk score rose %(n)s points since the decision (%(old)s to %(new)s)"),
                        "params": {"n": rise, "old": approval.get("score_at_decision"), "new": vendor.get("overall")}})

    before = set(approval.get("criticals") or [])
    for d in vendor.get("drivers") or []:
        if d.get("floor", 0) >= CRITICAL_FLOOR and driver_key(d) not in before:
            reasons.append({"text": N_("New critical finding since the decision"), "params": {},
                            "driver": d})

    overdue = states.count("overdue")
    if overdue:
        reasons.append({"text": N_("%(n)s condition(s) overdue"), "params": {"n": overdue}})

    if approval.get("renewal_date"):
        try:
            days = (date.fromisoformat(approval["renewal_date"]) - today).days
            if days <= 0:
                reasons.append({"text": N_("Renewal date reached (%(date)s)"),
                                "params": {"date": approval["renewal_date"]}, "date_param": "date"})
            elif days <= RENEWAL_WARNING_DAYS:
                notes.append({"text": N_("Renewal due in %(n)s days"), "params": {"n": days}})
        except ValueError:
            pass

    decision = approval["decision"]
    if decision == "rejected":
        status = "rejected"
    elif reasons:
        status = "review"
    elif decision == "conditional" and any(s in ("open",) for s in states):
        status = "conditional"
    else:
        status = "approved"
    return {"status": status, "reasons": reasons, "notes": notes,
            "open": states.count("open"), "overdue": overdue, "met": states.count("met")}


def auto_met(conditions, latest_dims):
    """Conditions linked to a finding that the latest scan no longer observes.

    Only when that finding's source ran in the latest scan: a failed source
    never counts as a fix.
    """
    found = changes.extract(latest_dims)
    ran = changes.ran(latest_dims)
    out = []
    for c in conditions:
        fp = c.get("fingerprint")
        if c["status"] != "open" or not fp:
            continue
        kind = fp.split("|", 1)[0]
        if changes.KIND_SOURCE.get(kind) in ran and fp not in found:
            out.append(c)
    return out


def suggested_findings(latest_dims, limit=40):
    """Findings a condition can be linked to, worst first (for the form)."""
    found = changes.extract(latest_dims)
    items = [f for f in found.values() if f["severity"] in ("high", "medium")]
    items.sort(key=lambda f: (changes.SEVERITY_ORDER.get(f["severity"], 9), f["label"]))
    return items[:limit]


# ---------------------------------------------------------------- storage

SCHEMA = """
CREATE TABLE IF NOT EXISTS usage_scopes (
    vendor_id    INTEGER PRIMARY KEY REFERENCES vendors(id) ON DELETE CASCADE,
    data_class   TEXT NOT NULL,
    environment  TEXT NOT NULL,
    access       TEXT NOT NULL,
    users        INTEGER,
    purpose      TEXT,
    updated_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
CREATE TABLE IF NOT EXISTS approvals (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id          INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    decision           TEXT NOT NULL,
    rationale          TEXT NOT NULL,
    decided_by         TEXT NOT NULL,
    decided_at         TEXT NOT NULL DEFAULT (datetime('now')),
    data_class         TEXT NOT NULL,
    environment        TEXT NOT NULL,
    access             TEXT NOT NULL,
    users              INTEGER,
    purpose            TEXT,
    renewal_date       TEXT,
    score_at_decision  INTEGER,
    criticals          TEXT
);
CREATE INDEX IF NOT EXISTS idx_approvals_vendor ON approvals(vendor_id, id);
CREATE TABLE IF NOT EXISTS conditions (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    approval_id  INTEGER NOT NULL REFERENCES approvals(id) ON DELETE CASCADE,
    text         TEXT NOT NULL,
    due_date     TEXT,
    fingerprint  TEXT,
    finding      TEXT,
    status       TEXT NOT NULL DEFAULT 'open',
    status_note  TEXT,
    status_at    TEXT
);
CREATE TABLE IF NOT EXISTS vendor_notes (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id    INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    fingerprint  TEXT,
    finding      TEXT,
    note         TEXT NOT NULL,
    author       TEXT,
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def ensure_tables(conn):
    conn.executescript(SCHEMA)
    cols = {r[1] for r in conn.execute("PRAGMA table_info(approvals)")}
    if "scan_id" not in cols:       # added 11 Dec: the scan the decision was based on
        conn.execute("ALTER TABLE approvals ADD COLUMN scan_id INTEGER")


def _row(r):
    return dict(r) if r else None


def get_scope(conn, vendor_id):
    return _row(conn.execute("SELECT * FROM usage_scopes WHERE vendor_id = ?", (vendor_id,)).fetchone())


def set_scope(conn, vendor_id, scope):
    conn.execute(
        """INSERT INTO usage_scopes(vendor_id, data_class, environment, access, users, purpose, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, datetime('now', 'localtime'))
           ON CONFLICT(vendor_id) DO UPDATE SET data_class = excluded.data_class,
             environment = excluded.environment, access = excluded.access, users = excluded.users,
             purpose = excluded.purpose, updated_at = excluded.updated_at""",
        (vendor_id, scope["data_class"], scope["environment"], scope["access"], scope.get("users"),
         scope.get("purpose")))


def latest_approval(conn, vendor_id):
    a = _row(conn.execute("SELECT * FROM approvals WHERE vendor_id = ? ORDER BY id DESC LIMIT 1",
                          (vendor_id,)).fetchone())
    if a:
        a["criticals"] = json.loads(a["criticals"] or "[]")
    return a


def list_approvals(conn, vendor_id):
    rows = [dict(r) for r in conn.execute("SELECT * FROM approvals WHERE vendor_id = ? ORDER BY id DESC",
                                          (vendor_id,))]
    for a in rows:
        a["criticals"] = json.loads(a["criticals"] or "[]")
        a["conditions"] = list_conditions(conn, a["id"])
    return rows


def list_conditions(conn, approval_id):
    return [dict(r) for r in conn.execute("SELECT * FROM conditions WHERE approval_id = ? ORDER BY id",
                                          (approval_id,))]


def record_decision(conn, vendor_id, form, vendor):
    """Save a decision and its conditions; the approved scope becomes the current use."""
    cur = conn.execute(
        """INSERT INTO approvals(vendor_id, decision, rationale, decided_by, data_class, environment, access,
             users, purpose, renewal_date, score_at_decision, criticals, scan_id, decided_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, datetime('now', 'localtime'))""",
        (vendor_id, form["decision"], form["rationale"], form["decided_by"], form["data_class"],
         form["environment"], form["access"], form.get("users"), form.get("purpose"),
         form.get("renewal_date") or None, vendor.get("overall"),
         json.dumps(critical_keys(vendor.get("drivers"))), form.get("scan_id")))
    aid = cur.lastrowid
    for c in form.get("conditions") or []:
        conn.execute("INSERT INTO conditions(approval_id, text, due_date, fingerprint, finding) VALUES (?, ?, ?, ?, ?)",
                     (aid, c["text"], c.get("due_date") or None, c.get("fingerprint") or None, c.get("finding")))
    set_scope(conn, vendor_id, form)
    return aid


def set_condition(conn, cid, status, note=None):
    conn.execute("UPDATE conditions SET status = ?, status_note = ?, status_at = datetime('now', 'localtime') WHERE id = ?",
                 (status, note, cid))


def condition_vendor(conn, cid):
    r = conn.execute("SELECT a.vendor_id FROM conditions c JOIN approvals a ON a.id = c.approval_id WHERE c.id = ?",
                     (cid,)).fetchone()
    return r["vendor_id"] if r else None


def add_note(conn, vendor_id, note, author=None, fingerprint=None, finding=None):
    conn.execute("INSERT INTO vendor_notes(vendor_id, fingerprint, finding, note, author, created_at) "
                 "VALUES (?, ?, ?, ?, ?, datetime('now', 'localtime'))",
                 (vendor_id, fingerprint or None, finding, note, author or None))


def list_notes(conn, vendor_id):
    return [dict(r) for r in conn.execute("SELECT * FROM vendor_notes WHERE vendor_id = ? ORDER BY id DESC",
                                          (vendor_id,))]


def refresh(conn, vendor, latest_dims, today=None):
    """Mark linked conditions met from the latest scan, then evaluate. Returns the page state."""
    approval = latest_approval(conn, vendor["id"])
    conditions = list_conditions(conn, approval["id"]) if approval else []
    if latest_dims is not None:
        for c in auto_met(conditions, latest_dims):
            set_condition(conn, c["id"], "met", "auto:" + (vendor.get("last_scan") or ""))
            c["status"], c["status_note"] = "met", "auto:" + (vendor.get("last_scan") or "")
    scope = get_scope(conn, vendor["id"])
    state = evaluate(approval, conditions, scope, vendor, today)
    for c in conditions:
        c["state"] = condition_state(c, today)
    return {"approval": approval, "conditions": conditions, "scope": scope, **state}


def compare_findings(old_dims, new_dims):
    """Findings at decision time against now: fixed, still open, new (medium and high only)."""
    if old_dims is None or new_dims is None:
        return None
    d = changes.diff(old_dims, new_dims)
    old, new = changes.extract(old_dims), changes.extract(new_dims)
    keep = lambda f: f["severity"] in ("high", "medium")
    still = [f for fp, f in new.items() if fp in old and keep(f)]
    still.sort(key=lambda f: (changes.SEVERITY_ORDER.get(f["severity"], 9), f["label"]))
    return {"fixed": [f for f in d["gone"] if keep(f)], "still_open": still,
            "new": [f for f in d["appeared"] if keep(f)], "not_compared": d["skipped_sources"]}


def export(state, notes, history):
    """Plain data for the JSON export."""
    def cond(c):
        return {k: c.get(k) for k in ("text", "due_date", "finding", "status", "status_note")} | {"state": c.get("state")}
    def dec(a):
        return {k: a.get(k) for k in ("decision", "rationale", "decided_by", "decided_at", "data_class", "environment",
                                     "access", "users", "purpose", "renewal_date", "score_at_decision")}
    return {
        "status": state.get("status"),
        "review_reasons": [r["text"] % r["params"] if r.get("params") else r["text"] for r in state.get("reasons", [])],
        "current_use": state.get("scope"),
        "decision": dec(state["approval"]) if state.get("approval") else None,
        "conditions": [cond(c) for c in state.get("conditions", [])],
        "notes": [{k: n.get(k) for k in ("note", "author", "finding", "created_at")} for n in notes],
        "history": [dec(h) | {"conditions": [cond(c) for c in h.get("conditions", [])]} for h in history],
    }
