"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

scoring.py: Layer 2 scoring engine
  technical score = average of the dimension scores collected so far
  business risk   = technical score x sector weight x crown jewel weight, capped at 100
Phase 2 refines the weights once all five sources are live.
"""

DIMENSIONS = [
    ("breach", "Breach history", "Have I Been Pwned"),
    ("ports", "Exposed services", "Shodan"),
    ("tls", "TLS configuration", "SSL Labs"),
    ("cves", "Known vulnerabilities", "NVD / CVE"),
    ("credentials", "Leaked credentials", "DeHashed"),
]

SECTOR_WEIGHTS = {"Fintech": 1.25, "Healthcare": 1.3, "Government": 1.3, "Retail": 1.1,
                  "Energy": 1.2, "Education": 1.05, "Other": 1.0}
CROWN_WEIGHTS = {"PII": 1.1, "Payments": 1.15, "IP": 1.05}


def risk_level(score):
    if score is None:
        return "pending"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def multiplier(sector, crown_jewels):
    sector_w = SECTOR_WEIGHTS.get(sector, 1.0)
    crown_w = max([CROWN_WEIGHTS.get(c, 1.0) for c in crown_jewels] or [1.0])
    return sector_w, crown_w, round(sector_w * crown_w, 2)


def business_score(dimension_scores, sector, crown_jewels):
    """dimension_scores: {"breach": 50, "tls": 5, ...}; missing or None values are skipped."""
    scored = [s for s in dimension_scores.values() if s is not None]
    sector_w, crown_w, mult = multiplier(sector, crown_jewels)
    if not scored:
        return {"base": None, "sector_weight": sector_w, "crown_weight": crown_w,
                "multiplier": mult, "overall": None, "scored": 0}
    base = round(sum(scored) / len(scored), 1)
    return {"base": base, "sector_weight": sector_w, "crown_weight": crown_w,
            "multiplier": mult, "overall": min(100, round(base * mult)), "scored": len(scored)}
