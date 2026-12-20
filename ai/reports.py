"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

ai/reports.py: four reports from one scan, for four audiences

  technical    security engineers: what is wrong and where
  executive    leadership: business risk in plain language
  procurement  questions to ask the vendor before signing or renewing
  remediation  ordered actions, built only from the built-in fixes

Flow: evidence pack -> AI writes JSON with citations -> checker removes any
statement not grounded in the cited evidence -> if anything was removed, the AI
gets one more try with the list of problems -> any section still empty falls
back to the built-in text. The built-in report needs no AI at all.
"""

import json
import re

from ai import checker, evidence, providers
from i18n import label

SECTIONS = ["technical", "scenarios", "executive", "procurement", "remediation"]
LANG_NAMES = {"en": "English", "fr": "French"}

SYSTEM = """You are a senior third-party cyber risk analyst. A company is assessing one of its vendors and needs a clear, specific, detailed report.

Rules you must follow:
1. Use ONLY the EVIDENCE and FIXES given. They come from a scan of public sources. Do not use outside knowledge about the vendor.
2. Every statement must list the IDs it relies on in "cites" (for example ["E12", "F1"]).
3. Never write a CVE ID, IP address, hostname, date or number unless it appears in the evidence you cite. Do not invent deadlines, percentages, costs or people's names.
4. Recommend only fixes listed under FIXES. Explain consequences using the "What could happen" text of the fix you cite.
5. If something was not measured, say so plainly. Do not guess.
6. Write in {language}. Keep CVE IDs, hostnames and IP addresses exactly as written.

Be specific: name the exact host, address, port, software, CVE, certificate or breach from the evidence. Avoid vague phrases like "some issues".

Return ONLY a JSON object, no other text, in this exact shape:
{{
  "technical":   [{{"fix": "F..", "text": "...", "cites": ["E..", "F.."]}}],
  "scenarios":   [{{"text": "...", "cites": ["E..", "F.."]}}],
  "executive":   [{{"text": "...", "cites": ["E.."]}}],
  "procurement": [{{"text": "...", "cites": ["E.."]}}],
  "remediation": [{{"text": "...", "cites": ["F..", "E.."]}}]
}}

technical: one item per fix (F1, F2 ...), with "fix" set to that F ID. In 3 to 5 sentences explain, for an engineer:
  what exactly is wrong and where (hosts, addresses, ports, CVEs, certificates from the evidence),
  how an attacker would use it (use the MITRE ATT&CK techniques listed in that fix), and what the business could lose.
  For stolen logins, explain they were stolen by infostealer malware on infected computers and sold on criminal markets,
  not that the vendor stored passwords badly.
Use the "Check" facts to state clearly what was checked and found clean (for example no expired certificates).
scenarios: 2 to 4 realistic attack scenarios. Each is a short story (3 to 4 sentences) showing how an attacker could combine the findings,
  step by step, and what the business impact would be. Cite every finding and fix used.
executive: 6 to 10 sentences for leadership, no jargon. Cover: the overall risk level and what it means for the business;
  the three most serious issues and their business consequences; what was checked and found clean;
  what the company should require from the vendor and what decision is needed.
procurement: 4 to 8 precise questions to ask the vendor, each tied to a specific finding, asking for evidence (screenshot, report, policy).
remediation: one entry per fix in priority order. Each says what to do, on which hosts or items, who does it, and how it will be verified."""

RETRY = """Your previous answer had problems. These statements were removed because they were not supported by the evidence they cited:
{problems}

Write the full JSON again. Fix every problem: cite the right IDs, and remove any CVE, host, address, date or number that is not in the cited evidence."""


def parse_json(text):
    """Pull the JSON object out of a model answer (models sometimes wrap it in ``` fences)."""
    if not text:
        return None
    text = re.sub(r"^```(?:json)?|```$", "", text.strip(), flags=re.M).strip()
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end <= start:
        return None
    try:
        return json.loads(text[start:end + 1])
    except ValueError:
        return None


# ---------------------------------------------------------------- built-in (no AI)

def builtin(pack, fix_cards, v, gettext):
    """Deterministic report from the same evidence, in the user's language."""
    _ = gettext
    facts = pack["facts"]
    fid = {f["group"]: f["id"] for f in facts}
    findings = [f for f in facts if f["group"] == "finding"]
    drivers = [f for f in facts if f["group"] == "driver"]
    fixes = pack["fixes"]
    out = {s: [] for s in SECTIONS}

    for c, f in zip(fix_cards, fixes):
        out["technical"].append({"fix": f["id"], "text": label(c["why"]), "cites": [f["id"]]})
    if not out["technical"]:
        out["technical"].append({"text": _("No medium or high severity findings in this scan."), "cites": [fid["score"]]})

    out["executive"].append({"text": _("%(domain)s has a business risk score of %(score)s out of 100.",
                                       domain=v["domain"], score=v.get("overall")), "cites": [fid["score"]]})
    if drivers:
        out["executive"].append({"text": _("The score is driven mainly by: %(reason)s",
                                           reason=drivers[0]["text"].split("because: ", 1)[-1]),
                                 "cites": [drivers[0]["id"]]})
    issues = [f for f in facts if f["group"] == "check" and f["text"].startswith("Check (issue)")]
    clean = [f for f in facts if f["group"] == "check" and f["text"].startswith("Check (clean)")]
    for f in issues[:4]:
        out["executive"].append({"text": f["text"].split("): ", 1)[-1], "cites": [f["id"]]})
    if clean:
        out["executive"].append({"text": _("Checked and found clean: %(list)s",
                                           list=" ".join(f["text"].split("): ", 1)[-1] for f in clean[:3])),
                                 "cites": [f["id"] for f in clean[:3]]})
    if fixes:
        out["executive"].append({"text": _("%(n)s fixes are recommended. The most urgent: %(fix)s.",
                                           n=len(fixes), fix=label(fix_cards[0]["title"])), "cites": [fixes[0]["id"]]})

    for c, f in list(zip(fix_cards, fixes))[:3]:
        if c.get("impact"):
            out["scenarios"].append({"text": label(c["title"]) + ": " + label(c["impact"]), "cites": [f["id"]]})
    if not out["scenarios"]:
        out["scenarios"].append({"text": _("No attack scenario stands out from this scan."), "cites": [fid["score"]]})
    for c, f in zip(fix_cards, fixes):
        out["procurement"].append({"text": _("Can you show evidence that this has been done: %(fix)s?",
                                             fix=label(c["title"]).lower() if c["title"] else ""), "cites": [f["id"]]})
        out["remediation"].append({"text": label(c["title"]) + ": " + "; ".join(x["label"] for x in c["findings"][:4]),
                                   "cites": [f["id"]]})
    out["procurement"].append({"text": _("Who is your security contact, and how quickly do you notify customers of a breach?"),
                               "cites": [fid["vendor"]]})
    return out


# ---------------------------------------------------------------- AI

def generate(cfg, pack, fix_cards, v, language, gettext):
    """Run the AI with one retry; returns the stored report dict."""
    index = evidence.by_id(pack)
    system = SYSTEM.format(language=LANG_NAMES.get(language, "English"))
    user = evidence.as_text(pack)
    attempts, all_problems = 0, []
    clean, stats = {s: [] for s in SECTIONS}, {"statements": 0, "verified": 0, "removed": 0}
    error = None
    for attempt in range(2):
        attempts += 1
        prompt = user if attempt == 0 else user + "\n\n" + RETRY.format(problems="\n".join(f"- {p}" for p in all_problems[-20:]))
        try:
            raw = providers.complete(cfg, system, prompt)
        except providers.AIError as e:
            error = str(e)
            break
        data = parse_json(raw)
        if data is None:
            all_problems = ["the answer was not valid JSON in the required shape"]
            continue
        clean, problems, stats = checker.check_report(data, index, pack["domain"], SECTIONS)
        all_problems = problems
        if not problems:
            break

    fallback = builtin(pack, fix_cards, v, gettext)
    sources = {}
    for s in SECTIONS:
        if clean.get(s):
            sources[s] = "ai"
        else:
            clean[s] = fallback[s]
            sources[s] = "builtin"
    return {
        "sections": clean, "sources": sources, "stats": stats, "problems": all_problems,
        "attempts": attempts, "error": error, "provider": cfg.get("provider"), "model": cfg.get("model"),
        "language": language, "pack": pack,
    }


# ---------------------------------------------------------------- storage

SCHEMA = """
CREATE TABLE IF NOT EXISTS ai_reports (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id   INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    scan_id     INTEGER,
    created_at  TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
    language    TEXT,
    provider    TEXT,
    model       TEXT,
    content     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_ai_reports_vendor ON ai_reports(vendor_id, id);
"""


def ensure_tables(conn):
    conn.executescript(SCHEMA)


def save(conn, vendor_id, scan_id, report):
    cur = conn.execute("INSERT INTO ai_reports(vendor_id, scan_id, created_at, language, provider, model, content) "
                       "VALUES (?, ?, datetime('now', 'localtime'), ?, ?, ?, ?)",
                       (vendor_id, scan_id, report["language"], report["provider"], report["model"], json.dumps(report)))
    return cur.lastrowid


def latest(conn, vendor_id, scan_id, language):
    row = conn.execute("SELECT * FROM ai_reports WHERE vendor_id = ? AND scan_id IS ? AND language = ? "
                       "ORDER BY id DESC LIMIT 1", (vendor_id, scan_id, language)).fetchone()
    if not row:
        return None
    rep = json.loads(row["content"])
    rep["created_at"], rep["id"] = row["created_at"], row["id"]
    return rep


def finding_cards(pack, fix_cards, report):
    """Technical report cards: one per fix, with the exact evidence, ATT&CK techniques, exposure,
    remediation and the (checked) explanation. Everything except the explanation comes from code."""
    import fixes as fixlib
    explain = {}
    for item in (report.get("sections") or {}).get("technical") or []:
        if item.get("fix"):
            explain.setdefault(item["fix"], []).append(item)
    cards = []
    for c, f in zip(fix_cards, pack["fixes"]):
        facts = [x for x in pack["facts"] if x.get("fix") == c["key"]]
        cards.append({
            "id": f["id"], "key": c["key"], "title": c["title"], "severity": fixlib.severity(c),
            "facts": facts, "attack": [{"id": t, "name": n, "url": fixlib.attack_url(t)} for t, n in c["attack"]],
            "impact": c["impact"], "why": c["why"], "steps": c["steps"], "owner": c["owner"], "verify": c["verify"],
            "effort": c["effort"], "explanations": explain.get(f["id"], []),
            "count": len(c["findings"]), "findings": c["findings"],
        })
    order = {"critical": 0, "high": 1, "medium": 2}
    cards.sort(key=lambda x: order.get(x["severity"], 9))
    return cards
