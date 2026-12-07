"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

app.py: Flask application entry point
"""

from flask import Flask, jsonify, render_template

from config import Config
from db.database import init_db

SECTORS = ["Fintech", "Healthcare", "Government", "Retail", "Energy", "Education", "Other"]
CROWN_JEWELS = ["PII", "Payments", "IP"]


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    init_db(app)

    @app.route("/")
    def index():
        return render_template("index.html", sectors=SECTORS, crown_jewels=CROWN_JEWELS)

    @app.route("/health")
    def health():
        return jsonify(status="ok", app="GeoThreatLens")

    return app


if __name__ == "__main__":
    app = create_app()
    app.run(host="127.0.0.1", port=5000, debug=app.config["DEBUG"])
