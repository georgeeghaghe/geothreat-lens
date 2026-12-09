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
    status         TEXT NOT NULL DEFAULT 'complete', -- running, complete or failed
    overall_score  REAL,                             -- final score after business impact multiplier
    scanned_at     TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS findings (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id       INTEGER NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    source        TEXT NOT NULL,          -- hibp, ssllabs, shodan, nvd, dehashed
    dimension     TEXT NOT NULL,          -- breach, tls, ports, cves, credentials
    score         REAL,                   -- 0 to 100 risk for this dimension, NULL if the source failed
    finding       TEXT,                   -- one-line summary shown on the Overview tab
    error         TEXT,                   -- why the source failed, if it did
    raw_json      TEXT,                   -- summarised source response, no credentials
    collected_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE INDEX IF NOT EXISTS idx_scans_vendor ON scans(vendor_id, scanned_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);

-- Breach watch: local cache of the Have I Been Pwned breach catalogue
CREATE TABLE IF NOT EXISTS breach_feed (
    name          TEXT PRIMARY KEY,       -- HIBP stable identifier
    title         TEXT NOT NULL,
    domain        TEXT,
    breach_date   TEXT,
    added_date    TEXT,
    pwn_count     INTEGER DEFAULT 0,
    data_classes  TEXT,                   -- JSON array
    is_verified   INTEGER DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_breach_feed_added ON breach_feed(added_date);

-- Small key/value store for app state such as feed refresh times
CREATE TABLE IF NOT EXISTS app_meta (
    key    TEXT PRIMARY KEY,
    value  TEXT
);

-- NVD lookups cached for 7 days so re-scans do not repeat slow API calls
CREATE TABLE IF NOT EXISTS nvd_cache (
    cve_id      TEXT PRIMARY KEY,
    data        TEXT NOT NULL,         -- parsed JSON: cvss, severity, description, KEV flags
    fetched_at  TEXT NOT NULL
);
