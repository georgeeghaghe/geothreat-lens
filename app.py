"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

app.py: Flask application entry point and page routes
"""

from datetime import datetime, timezone

from flask import Flask, abort, jsonify, redirect, render_template, request, url_for

import sample_data
import scanner
import scoring
from collectors import breach_watch
from collectors.common import normalise_domain
from config import Config
from db import repository as repo
from db.database import init_db

SECTORS = ["Fintech", "Healthcare", "Government", "Retail", "Energy", "Education", "Other"]
CROWN_JEWELS = ["PII", "Payments", "IP"]


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    init_db(app)
    db_path = app.config["DATABASE_PATH"]
    user_agent = app.config["HIBP_USER_AGENT"]
    breach_watch.refresh_in_background(db_path, user_agent)

    # ---------- template helpers ----------
    @app.template_filter("compact")
    def compact(n):
        """2500000 -> 2.5M"""
        n = int(n or 0)
        for size, suffix in ((1_000_000_000, "B"), (1_000_000, "M"), (1_000, "K")):
            if n >= size:
                return f"{n / size:.1f}".rstrip("0").rstrip(".") + suffix
        return str(n)

    @app.template_filter("ago")
    def ago(value):
        """ISO date or datetime -> 'today', '3 days ago', '2 months ago'"""
        if not value:
            return ""
        when = value if isinstance(value, datetime) else datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        days = (datetime.now(timezone.utc) - when).days
        if days <= 0:
            return "today"
        if days == 1:
            return "yesterday"
        if days < 31:
            return f"{days} days ago"
        months = days // 30
        return f"{months} month{'s' if months > 1 else ''} ago"

    def using_sample():
        """Show the fictional vendors only until the first real scan is saved."""
        with repo.connect(db_path) as conn:
            return not repo.has_vendors(conn)

    @app.context_processor
    def helpers():
        return {
            "dimensions": scoring.DIMENSIONS,
            "risk_level": scoring.risk_level,
            "sparkline": sample_data.sparkline_points,
            "using_sample_data": using_sample(),
        }

    def all_vendors():
        if using_sample():
            return sample_data.all_vendors()
        with repo.connect(db_path) as conn:
            return repo.list_vendors(conn)

    def load_vendor(vid):
        if using_sample():
            vendor = sample_data.get_vendor(vid)
        else:
            with repo.connect(db_path) as conn:
                vendor = repo.get_vendor(conn, vid)
        if vendor is None:
            abort(404)
        return vendor

    def home(error=None, form=None, status=200):
        breach_watch.refresh_in_background(db_path, user_agent)
        return render_template(
            "index.html", sectors=SECTORS, crown_jewels=CROWN_JEWELS,
            news=breach_watch.latest(db_path, 5), news_updated=breach_watch.last_updated(db_path),
            error=error, form=form or {},
        ), status

    # ---------- Layer 0: assessment request ----------
    @app.route("/")
    def index():
        return home()

    @app.route("/scan", methods=["POST"])
    def scan():
        form = request.form
        try:
            domain = normalise_domain(form.get("domain", ""))
        except ValueError as e:
            return home(str(e), form, 400)
        sector = form.get("sector") if form.get("sector") in SECTORS else "Other"
        crown = [c for c in form.getlist("crown_jewels") if c in CROWN_JEWELS]
        email = (form.get("alert_email") or "").strip()
        if email and ("@" not in email or len(email) > 254):
            return home("That alert email does not look valid", form, 400)

        scan_id = scanner.start_scan(db_path, domain, sector, crown, email, app.config)
        return redirect(url_for("scan_progress", scan_id=scan_id))

    @app.route("/scans/<int:scan_id>")
    def scan_progress(scan_id):
        with repo.connect(db_path) as conn:
            s = repo.get_scan(conn, scan_id)
        if not s:
            abort(404)
        return render_template("scan_progress.html", scan=s, sources=scanner.SOURCES)

    @app.route("/api/scans/<int:scan_id>")
    def scan_status(scan_id):
        with repo.connect(db_path) as conn:
            s = repo.get_scan(conn, scan_id)
        if not s:
            abort(404)
        return jsonify(status=s["status"], vendor_id=s["vendor_id"], overall=s["overall_score"],
                       findings=s["findings"],
                       vendor_url=url_for("vendor_overview", vid=s["vendor_id"]))

    # ---------- Layer 5: vendor portfolio ----------
    @app.route("/vendors")
    def vendors():
        vendor_list = all_vendors()
        matches = breach_watch.vendor_matches(db_path, [v["domain"] for v in vendor_list])
        return render_template("vendors.html", vendors=vendor_list, matches=matches, active="vendors")

    # ---------- Layers 1 and 2: evidence and scoring ----------
    @app.route("/vendors/<int:vid>")
    def vendor_overview(vid):
        return render_template("vendor_overview.html", v=load_vendor(vid), tab="overview", active="vendors")

    # ---------- Layer 3: AI narrative ----------
    @app.route("/vendors/<int:vid>/reports")
    def vendor_reports(vid):
        return render_template("vendor_reports.html", v=load_vendor(vid), tab="reports", active="vendors")

    # ---------- Layer 5: monitoring ----------
    @app.route("/vendors/<int:vid>/monitoring")
    def vendor_monitoring(vid):
        return render_template("vendor_monitoring.html", v=load_vendor(vid), tab="monitoring", active="vendors")

    # ---------- Layer 6: gated ML prediction ----------
    @app.route("/vendors/<int:vid>/prediction")
    def vendor_prediction(vid):
        v = load_vendor(vid)
        ready = v["prediction"].get("enabled") and v["scan_count"] >= sample_data.MIN_WEEKS_FOR_PREDICTION
        forecast = sample_data.predict(v["history"]) if ready else None
        return render_template("vendor_prediction.html", v=v, tab="prediction", active="vendors",
                               ready=ready, forecast=forecast, min_weeks=sample_data.MIN_WEEKS_FOR_PREDICTION)

    # ---------- Layer 4: exports ----------
    @app.route("/vendors/<int:vid>/export.json")
    def vendor_json(vid):
        v = load_vendor(vid)
        payload = {
            "vendor": v["domain"],
            "sector": v["sector"],
            "crown_jewels": v["crown_jewels"],
            "overall_score": v["overall"],
            "risk_level": v["level"],
            "base_score": v["base_score"],
            "business_multiplier": v["multiplier"],
            "dimensions": {k: {"score": d["score"], "finding": d["finding"]} for k, d in v["dimensions"].items()},
            "last_scan": v["last_scan"],
            "scan_count": v["scan_count"],
            "sample_data": using_sample(),
        }
        resp = jsonify(payload)
        resp.headers["Content-Disposition"] = f'attachment; filename="{v["domain"]}-scores.json"'
        return resp

    @app.route("/health")
    def health():
        return jsonify(status="ok", app="GeoThreatLens")

    @app.errorhandler(404)
    def not_found(e):
        return render_template("404.html"), 404

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=app.config["DEBUG"])
