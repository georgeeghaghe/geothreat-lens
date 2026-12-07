-- GeoThreatLens∞ - AI-powered vendor risk intelligence
-- Copyright (c) 2026 George Eghaghe
-- MIT Licence - https://github.com/georgeeghaghe/geothreat-lens
--
-- schema.sql: SQLite schema for vendors, scans and findings

CREATE TABLE IF NOT EXISTS vendors (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    domain        TEXT NOT NULL UNIQUE,
    sector        TEXT NOT NULL,
    crown_jewels  TEXT NOT NULL,          -- comma separated: PII,Payments,IP
    alert_email   TEXT,                   -- optional, only used for alerts
    created_at    TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS scans (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    vendor_id      INTEGER NOT NULL REFERENCES vendors(id) ON DELETE CASCADE,
    scan_type      TEXT NOT NULL DEFAULT 'manual',   -- manual or weekly
    overall_score  REAL,                             -- final score after business impact multiplier
    scanned_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source        TEXT NOT NULL,          -- hibp, ssllabs, shodan, nvd, dehashed
    dimension     TEXT NOT NULL,          -- breach, tls, ports, cves, credentials
    score         REAL,                   -- 0 to 100 risk for this dimension
    raw_json      TEXT,                   -- summarised source response, no credentials
    collected_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_scans_vendor ON scans(vendor_id, scanned_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
