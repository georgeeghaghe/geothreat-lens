"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

evidence_bundle.py: the evidence of one scan as a ZIP that proves it was not edited

Contents:
  README.txt            what is inside and how to check it
  scan.json             vendor, scan date, scores, scoring version
  sources/<name>.json   exactly what each source answered (raw evidence)
  findings.json         every finding with its confidence, source, time, command, links
  reverify.json         latest "Re-verify now" result, if any
  disputes.json         vendor disputes and their status, if any
  manifest.sha256       SHA-256 of every file above (same format as sha256sum)

The bundle's fingerprint is the SHA-256 of manifest.sha256. It is printed in the
technical report, so anyone holding the report can confirm the ZIP matches it.
The same scan always gives the same files and the same fingerprint: JSON keys
are sorted and the ZIP dates are set to the scan date.
"""

import hashlib
import io
import json
import re
import zipfile

import scoring

TOOL = "GeoThreatLens"


def _json(data):
    return (json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False, default=str) + "\n").encode("utf-8")


def _safe(name):
    return re.sub(r"[^a-z0-9_-]", "_", str(name).lower())[:40] or "source"


def files(v, scan, dims, cards, reverify=None, disputes=None):
    """{path: bytes}, without the manifest."""
    out = {
        "scan.json": _json({
            "tool": TOOL, "scoring_version": scoring.SCORING_VERSION,
            "vendor": {"domain": v["domain"], "sector": v.get("sector"), "crown_jewels": v.get("crown_jewels")},
            "scan": {"id": scan.get("id"), "scanned_at_utc": scan.get("at"), "business_risk": scan.get("score"),
                     "technical_score": v.get("base_score"), "multiplier": v.get("multiplier")},
        }),
        "findings.json": _json([{
            "finding": f["label"], "fingerprint": f["fp"], "severity": f.get("severity"), "fix": c["key"],
            "fix_title": c["title"], **(f.get("proof") or {}),
            **({"reverify": f["reverify"]} if f.get("reverify") else {}),
        } for c in cards or [] for f in c.get("findings") or []]),
    }
    for key in sorted(dims or {}):
        d = dims[key] or {}
        out[f"sources/{_safe(key)}.json"] = _json({
            "dimension": key, "score": d.get("score"), "finding": d.get("finding"), "error": d.get("error"),
            "checked_at": (d.get("evidence") or {}).get("checked_at") or d.get("checked_at"),
            "evidence": d.get("evidence") or {}})
    if reverify:
        out["reverify.json"] = _json(reverify)
    if disputes:
        out["disputes.json"] = _json(disputes)
    out["README.txt"] = (
        f"{TOOL} evidence bundle\n"
        f"Vendor: {v['domain']}\nScan: {scan.get('id')} at {scan.get('at')} UTC\n\n"
        "Each file in sources/ is exactly what that public source answered during the scan.\n"
        "findings.json lists every finding with how sure we are (confirmed, reported, possible),\n"
        "when it was checked, a command to repeat the check, and public links.\n\n"
        "To prove no file was changed:\n"
        "  Windows PowerShell:  Get-FileHash -Algorithm SHA256 <file>   (compare with manifest.sha256)\n"
        "  macOS / Linux:       sha256sum -c manifest.sha256\n"
        "The fingerprint printed in the technical report is the SHA-256 of manifest.sha256 itself.\n"
    ).encode("utf-8")
    return out


def manifest(contents):
    return "".join(f"{hashlib.sha256(data).hexdigest()}  {path}\n"
                   for path, data in sorted(contents.items())).encode("utf-8")


def fingerprint(contents):
    return hashlib.sha256(manifest(contents)).hexdigest()


def build_zip(contents, scanned_at):
    """ZIP bytes with fixed dates, so the same evidence gives the same file."""
    try:
        y, mo, d = (int(x) for x in scanned_at[:10].split("-"))
        h, mi = (int(x) for x in scanned_at[11:16].split(":"))
        stamp = (y, mo, d, h, mi, 0)
    except (TypeError, ValueError, IndexError):
        stamp = (2026, 1, 1, 0, 0, 0)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for path, data in sorted({**contents, "manifest.sha256": manifest(contents)}.items()):
            info = zipfile.ZipInfo(path, date_time=stamp)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            z.writestr(info, data)
    return buf.getvalue()
