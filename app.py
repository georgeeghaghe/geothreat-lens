"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

app.py: Flask application entry point and page routes
"""

from flask import Flask, abort, jsonify, render_template

import sample_data as data
from config import Config
from db.database import init_db

SECTORS = ["Fintech", "Healthcare", "Government", "Retail", "Energy", "Education", "Other"]
CROWN_JEWELS = ["PII", "Payments", "IP"]


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    init_db(app)

    @app.context_processor
    def helpers():
        return {
            "dimensions": data.DIMENSIONS,
            "risk_level": data.risk_level,
            "sparkline": data.sparkline_points,
            "using_sample_data": True,  # set to False once Phase 2 writes real scans
        }

    def load_vendor(vid):
        vendor = data.get_vendor(vid)
        if vendor is None:
            abort(404)
        return vendor

    # ---------- Layer 0: assessment request ----------
    @app.route("/")
    def index():
        return render_template("index.html", sectors=SECTORS, crown_jewels=CROWN_JEWELS)

    # ---------- Layer 5: vendor portfolio ----------
    @app.route("/vendors")
    def vendors():
        return render_template("vendors.html", vendors=data.all_vendors(), active="vendors")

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
        ready = v["prediction"].get("enabled") and v["scan_count"] >= data.MIN_WEEKS_FOR_PREDICTION
        forecast = data.predict(v["history"]) if ready else None
        return render_template("vendor_prediction.html", v=v, tab="prediction", active="vendors",
                               ready=ready, forecast=forecast, min_weeks=data.MIN_WEEKS_FOR_PREDICTION)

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
            "dimensions": {k: d["score"] for k, d in v["dimensions"].items()},
            "last_scan": v["last_scan"],
            "sample_data": True,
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
