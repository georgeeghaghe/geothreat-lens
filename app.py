"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

app.py: Flask application entry point and page routes
"""

import os
import sys
import threading
import webbrowser
from datetime import date, datetime, timezone
from urllib.parse import urlparse

from flask import Flask, Response, abort, g, jsonify, make_response, redirect, render_template, request, url_for
from flask_babel import Babel, format_date, get_locale, ngettext, gettext as _

import i18n
import approvals
import disputes
import evidence_bundle
import reverify
import security
import source_keys
from ai import evidence as ai_evidence, providers as ai_providers, reports as ai_reports, settings as ai_settings
import changes
import logins
import monitor
import checks
import compliance
import fixes
import sample_data
import scanner
import scoring
from collectors import breach_watch, hibp, infostealers
from collectors.common import normalise_domain
from config import Config
from db import repository as repo
from db.database import init_db


def _iso_or_none(value):
    """'2027-01-15' stays, anything else becomes None."""
    try:
        return date.fromisoformat((value or "").strip()).isoformat()
    except ValueError:
        return None

SECTORS = ["Fintech", "Healthcare", "Government", "Retail", "Energy", "Education", "Other"]
CROWN_JEWELS = ["PII", "Payments", "IP"]


def create_app():
    app = Flask(__name__)
    app.config.from_object(Config)
    app.config["BABEL_TRANSLATION_DIRECTORIES"] = os.path.join(app.root_path, "translations")
    Babel(app, locale_selector=i18n.select_locale)
    app.jinja_env.filters["label"] = i18n.label
    dimension_names = {k: name for k, name, _src in scoring.DIMENSIONS}
    dimension_names["surface"] = "Subdomains"
    app.jinja_env.filters["label_dimension"] = lambda key: i18n.label(dimension_names.get(key, key))
    init_db(app)
    db_path = app.config["DATABASE_PATH"]
    user_agent = app.config["HIBP_USER_AGENT"]
    with repo.connect(db_path) as conn:
        repo.rescore_all(conn)          # keeps old scans comparable when the scoring method changes
        approvals.ensure_tables(conn)
        ai_reports.ensure_tables(conn)
        logins.ensure_tables(conn)
        ai_settings.encrypt_saved_keys(conn)   # keys saved by older versions
        source_keys.encrypt_saved_keys(conn)
        reverify.ensure_tables(conn)
        disputes.ensure_tables(conn)
        monitor.ensure_tables(conn)
        monitor.encrypt_saved_password(conn)
    breach_watch.refresh_in_background(db_path, user_agent)

    # ---------- Layer 5: weekly re-scans and alerts (monitor.py) ----------
    base_url = f"http://localhost:{os.getenv('PORT', '5000')}"

    def rescan_vendor(row):
        with repo.connect(db_path) as conn:
            scan_settings = {**app.config, "ABUSEIPDB_API_KEY": source_keys.get(conn, "abuseipdb")}
        return scanner.run_now(db_path, row["id"], row["domain"], scan_settings)

    def monitor_in_background(force):
        from flask_babel import force_locale

        def run():
            with app.app_context():
                with repo.connect(db_path) as conn:
                    lang = monitor.mail_config(conn)["lang"]
                with force_locale(lang):
                    monitor.run_check(db_path, rescan_vendor, base_url, _, force=force)

        threading.Thread(target=run, daemon=True, name="monitor-now").start()

    app.extensions["gtl_monitor"] = {"rescan": rescan_vendor, "base_url": base_url}

    # ---------- protections for the app itself (security.py) ----------
    @app.before_request
    def guard_request():
        g.csp_nonce = security.new_nonce()
        if not security.host_allowed(request.host):
            # a website using DNS rebinding sends its own name, not localhost
            return Response("Host not allowed. Add it to ALLOWED_HOSTS if this is intended.",
                            status=400, mimetype="text/plain")
        if request.path != "/health" and not security.check_basic_auth(request.headers.get("Authorization")):
            return Response("Password required", status=401, mimetype="text/plain",
                            headers={"WWW-Authenticate": 'Basic realm="GeoThreatLens", charset="UTF-8"'})
        return None

    @app.after_request
    def security_headers(resp):
        return security.apply_headers(resp, getattr(g, "csp_nonce", "none"))

    @app.context_processor
    def inject_nonce():
        return {"csp_nonce": getattr(g, "csp_nonce", "")}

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
            return _("today")
        if days == 1:
            return _("yesterday")
        if days < 31:
            return ngettext("%(num)d day ago", "%(num)d days ago", days)
        return ngettext("%(num)d month ago", "%(num)d months ago", days // 30)

    @app.template_filter("fdate")
    def fdate(value):
        """ISO date -> '14 Mar 2023' in the user's language. Empty if unknown."""
        if not value:
            return ""
        try:
            return format_date(datetime.fromisoformat(str(value)[:10]).date(), "medium")
        except ValueError:
            return str(value)

    @app.template_filter("age")
    def age(value):
        """ISO date -> '3 years ago', '5 months ago', 'this month'."""
        band, _w, days = hibp.age_band(value)
        if days is None:
            return ""
        if days < 31:
            return _("this month")
        if days < 365:
            return ngettext("%(num)d month ago", "%(num)d months ago", days // 30)
        return ngettext("%(num)d year ago", "%(num)d years ago", int(days // 365.25))

    @app.template_filter("band")
    def band(value):
        """ISO date -> age band key: recent, mid, older, history, unknown."""
        return hibp.age_band(value)[0]

    def check_text(c):
        """Translate a check result with its parameters."""
        params = dict(c.get("params") or {})
        if "date" in params:
            params["date"] = fdate(params["date"])
        return i18n.label(c["text"]) % params if params else i18n.label(c["text"])

    def reason_text(r):
        """Translate an approval review reason with its parameters."""
        params = dict(r.get("params") or {})
        if r.get("translate_params"):
            params = {k: i18n.label(v) for k, v in params.items()}
        if r.get("date_param"):
            params[r["date_param"]] = fdate(params[r["date_param"]])
        text = i18n.label(r["text"]) % params if params else i18n.label(r["text"])
        d = r.get("driver")
        if d:
            text += ": " + (i18n.label(d["reason"]) % (d.get("params") or {}))
        return text

    def asset_version():
        """Changes whenever style.css changes, so browsers never keep an old copy."""
        try:
            return int(os.path.getmtime(os.path.join(app.static_folder, "css", "style.css")))
        except OSError:
            return 0

    def using_sample():
        """Show the fictional vendors only until the first real scan is saved."""
        with repo.connect(db_path) as conn:
            return not repo.has_vendors(conn)

    @app.context_processor
    def helpers():
        lang = str(get_locale())
        return {
            "current_lang": lang,
            "text_dir": i18n.text_direction(lang),
            "languages": list(i18n.LANGUAGES.items()),
            "label": i18n.label,
            "risk_label": i18n.risk_label,
            "band_label": i18n.band_label,
            "approval_label": lambda key: i18n.label(approvals.LABELS.get(key, key)),
            "status_label": lambda key: i18n.label(approvals.STATUS_LABELS.get(key, key)),
            "fix_for": fixes.for_finding,
            "compliance_refs": compliance.refs,
            "compliance_note": compliance.NOTE,
            "fix_labels": {"effort": fixes.EFFORT_LABELS, "owner": fixes.OWNER_LABELS, "verify": fixes.VERIFY_LABELS},
            "approval_scope": {"data_class": approvals.DATA_CLASSES, "environment": approvals.ENVIRONMENTS,
                               "access": approvals.ACCESS_LEVELS},
            "asset_version": asset_version,
            "reason_text": reason_text,
            "check_text": check_text,
            "dimensions": scoring.DIMENSIONS,
            "weights": scoring.WEIGHTS,
            "risk_level": scoring.risk_level,
            "sparkline": sample_data.sparkline_points,
            "using_sample_data": using_sample(),
        }

    def all_vendors():
        if using_sample():
            out = sample_data.all_vendors()
            for v in out:
                demo = sample_data.SAMPLE_APPROVALS.get(v["id"])
                v["approval_state"] = approvals.evaluate(demo["approval"], demo["conditions"], demo["scope"], v,
                                                         today=sample_data.TODAY) if demo else {"status": "none"}
            return out
        with repo.connect(db_path) as conn:
            out = repo.list_vendors(conn)
            for v in out:
                v["approval_state"] = approvals.refresh(conn, v, repo.latest_dimensions(conn, v["id"]))
            return out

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

    @app.route("/lang/<code>")
    def set_language(code):
        """Remember the chosen language for a year and go back to the same page."""
        back = request.referrer or ""
        target = back if urlparse(back).netloc == request.host else url_for("index")
        resp = make_response(redirect(target))
        if code in i18n.LANGUAGES:
            i18n.save_language(code)
            resp.set_cookie(i18n.COOKIE, code, max_age=365 * 24 * 3600, samesite="Lax")
        return resp

    # ---------- Layer 0: assessment request ----------
    @app.route("/")
    def index():
        return home()

    @app.route("/scan", methods=["POST"])
    def scan():
        form = request.form
        try:
            domain = normalise_domain(form.get("domain", ""))
        except ValueError:
            return home(_("Enter a valid vendor domain, for example acmecorp.com"), form, 400)
        sector = form.get("sector") if form.get("sector") in SECTORS else "Other"
        crown = [c for c in form.getlist("crown_jewels") if c in CROWN_JEWELS]
        email = (form.get("alert_email") or "").strip()
        if email and ("@" not in email or len(email) > 254):
            return home(_("That alert email does not look valid"), form, 400)

        with repo.connect(db_path) as conn:
            scan_settings = {**app.config, "ABUSEIPDB_API_KEY": source_keys.get(conn, "abuseipdb")}
        scan_id = scanner.start_scan(db_path, domain, sector, crown, email, scan_settings)
        return redirect(url_for("scan_progress", scan_id=scan_id))

    @app.route("/scans/<int:scan_id>")
    def scan_progress(scan_id):
        with repo.connect(db_path) as conn:
            s = repo.get_scan(conn, scan_id)
        if not s:
            abort(404)
        return render_template("scan_progress.html", scan=s, sources=scanner.SOURCES, photo="canopy")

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
    def latest_dims(v):
        """Evidence of the vendor's latest scan, for fixes and approval."""
        if using_sample():
            return v["dimensions"]
        with repo.connect(db_path) as conn:
            return repo.latest_dimensions(conn, v["id"])

    def latest_scan_id(vid):
        if using_sample():
            return None
        with repo.connect(db_path) as conn:
            scans = repo.list_scans(conn, vid)
        return scans[-1]["id"] if scans else None

    def latest_reverify(vid, scan_id):
        if not scan_id:
            return None
        with repo.connect(db_path) as conn:
            return reverify.latest(conn, vid, scan_id)

    def vendor_disputes(vid):
        """Disputes with their evidence-based status ([] for sample data)."""
        if using_sample():
            return []
        with repo.connect(db_path) as conn:
            scans = repo.list_scans(conn, vid)
            rv = reverify.latest(conn, vid, scans[-1]["id"]) if scans else None
            return disputes.evaluated(conn, vid, scans, lambda sid: repo.scan_dimensions(conn, sid), rv)

    def bundle_contents(vid):
        """Evidence bundle files for the latest scan, or None."""
        v = load_vendor(vid)
        if using_sample():
            return v, None, None
        with repo.connect(db_path) as conn:
            scans = repo.list_scans(conn, vid)
        if not scans:
            return v, None, None
        scan = scans[-1]
        dims = latest_dims(v)
        cards = fixes.recommend(dims, v["domain"])
        rv = latest_reverify(vid, scan["id"])
        reverify.apply(cards, rv)
        items = vendor_disputes(vid)
        disputes.apply(cards, items)
        return v, scan, evidence_bundle.files(v, scan, dims, cards, rv, disputes.export(items))

    @app.route("/vendors/<int:vid>/evidence.zip")
    def evidence_bundle_download(vid):
        v, scan, contents = bundle_contents(vid)
        if not contents:
            abort(404)
        resp = make_response(evidence_bundle.build_zip(contents, scan["at"]))
        resp.headers["Content-Type"] = "application/zip"
        resp.headers["Content-Disposition"] = f'attachment; filename="{v["domain"]}-evidence-scan{scan["id"]}.zip"'
        resp.headers["X-Evidence-Fingerprint"] = evidence_bundle.fingerprint(contents)
        return resp

    @app.route("/vendors/<int:vid>/disputes", methods=["POST"])
    def dispute_add(vid):
        v = _real_vendor(vid)
        scan_id = latest_scan_id(vid)
        f = request.form
        known = {x["fp"]: x["label"] for c in fixes.recommend(latest_dims(v), v["domain"]) for x in c["findings"]}
        fp, reason = f.get("fp"), (f.get("reason") or "").strip()
        if fp not in known or not reason or not scan_id:
            return redirect(url_for("vendor_reports", vid=vid, error="dispute") + "#disputes")
        with repo.connect(db_path) as conn:
            disputes.add(conn, vid, scan_id, fp, known[fp], reason, f.get("raised_by"))
        return redirect(url_for("vendor_reports", vid=vid) + "#disputes")

    @app.route("/vendors/<int:vid>/disputes/<int:did>/accept", methods=["POST"])
    def dispute_accept(vid, did):
        _real_vendor(vid)
        note = (request.form.get("note") or "").strip()
        if not note:
            return redirect(url_for("vendor_reports", vid=vid, error="accept") + "#disputes")
        with repo.connect(db_path) as conn:
            disputes.accept(conn, vid, did, note, request.form.get("by"))
        return redirect(url_for("vendor_reports", vid=vid) + "#disputes")

    @app.route("/vendors/<int:vid>/disputes/<int:did>/reopen", methods=["POST"])
    def dispute_reopen(vid, did):
        _real_vendor(vid)
        with repo.connect(db_path) as conn:
            disputes.reopen(conn, vid, did)
        return redirect(url_for("vendor_reports", vid=vid) + "#disputes")

    @app.route("/vendors/<int:vid>")
    def vendor_overview(vid):
        v = load_vendor(vid)
        diff, _ = compare(vid)
        cards = fixes.recommend(latest_dims(v), v["domain"])
        reverify.apply(cards, latest_reverify(vid, latest_scan_id(vid)))
        disputes.apply(cards, vendor_disputes(vid))
        return render_template("vendor_overview.html", v=v, tab="overview", active="vendors", diff=diff,
                               fix_cards=cards)

    @app.route("/vendors/<int:vid>/reverify", methods=["POST"])
    def vendor_reverify(vid):
        """Re-check the latest scan's live findings now (certificates, email/web/DNS, look-alikes)."""
        v = load_vendor(vid)
        scan_id = latest_scan_id(vid)
        if not scan_id:
            return redirect(url_for("vendor_reports", vid=vid))
        findings = [f for c in fixes.recommend(latest_dims(v), v["domain"]) for f in c["findings"]]
        outcome = reverify.run(v["domain"], findings)
        with repo.connect(db_path) as conn:
            reverify.save(conn, vid, scan_id, outcome)
        return redirect(url_for("vendor_reports", vid=vid) + "#verdict")

    # ---------- Layer 3: AI narrative ----------
    @app.route("/vendors/<int:vid>/reports")
    def vendor_reports(vid):
        ctx = report_context(vid)
        return render_template("vendor_reports.html", tab="reports", active="vendors",
                               error=request.args.get("error"), **ctx)

    AUDIENCES = ("executive", "technical", "procurement")

    @app.route("/vendors/<int:vid>/report/print")
    def report_print_default(vid):
        return redirect(url_for("report_print", vid=vid, audience="executive"))

    @app.route("/vendors/<int:vid>/report/<audience>/print")
    def report_print(vid, audience):
        """One report per audience, as a printable page: Print, then Save as PDF."""
        if audience not in AUDIENCES:
            abort(404)
        ctx = report_context(vid)
        _v, _scan, contents = bundle_contents(vid)
        ctx["bundle_fingerprint"] = evidence_bundle.fingerprint(contents) if contents else None
        return render_template("report_print.html", audience=audience,
                               generated=datetime.now().strftime("%Y-%m-%d %H:%M"),
                               approval=approval_state(ctx["v"])[0], **ctx)

    def report_context(vid):
        """Everything the Reports tab and the PDF report show, from the latest scan."""
        v = load_vendor(vid)
        pack, cards, scan_id = report_inputs(v)
        lang = str(get_locale())
        stored, login_check = None, None
        if not using_sample():
            with repo.connect(db_path) as conn:
                stored = ai_reports.latest(conn, vid, scan_id, lang)
                ai_info = ai_settings.public(conn)
                cfg = ai_settings.load(conn)
                login_check = logins.latest(conn, vid)
        else:
            ai_info, cfg = None, {}
        builtin = ai_reports.builtin(pack, cards, v, _)
        report = stored or {"sections": builtin, "sources": {s: "builtin" for s in ai_reports.SECTIONS},
                            "stats": None, "pack": pack, "problems": [], "provider": None}
        ready = bool(cfg.get("model")) and (not ai_providers.PROVIDERS[cfg["provider"]]["needs_key"] or cfg.get("api_key")) \
            if cfg else False
        dims_now = latest_dims(v) or {}
        check_list = sorted([c for c in checks.run(dims_now) if c["status"] != "not_checked"],   # only what was checked
                            key=lambda c: c["status"] != "issue")                          # issues first
        cert_ev = (dims_now.get("certs") or {}).get("evidence") or {}
        order = ["expired", "name_mismatch", "untrusted", "chain_incomplete", "expiring", "valid", "no_https", "not_public"]
        finding_cards = ai_reports.finding_cards(report["pack"], cards, report)
        return {
            "v": v, "report": report, "checks": check_list, "check_counts": checks.counts(check_list),
            "reverify": reverify.summary(latest_reverify(vid, scan_id)), "scan_id": scan_id,
            "disputes": vendor_disputes(vid),
            "dispute_choices": [(f["fp"], f["label"]) for c in cards for f in c["findings"]],
            "summary": checks.summary(check_list, finding_cards),
            "cert_rows": sorted(cert_ev.get("hosts") or [],
                                key=lambda r: (order.index(r["status"]) if r["status"] in order else 9, r["host"])),
            "cert_checked_at": cert_ev.get("checked_at"), "login_check": login_check,
            "creds_ev": (dims_now.get("credentials") or {}).get("evidence") or {},
            "cards": finding_cards,
            "compliance_cov": compliance.coverage(finding_cards),
            "fix_labels_all": {"effort": fixes.EFFORT_LABELS, "owner": fixes.OWNER_LABELS, "verify": fixes.VERIFY_LABELS},
            "evidence_index": ai_evidence.by_id(report["pack"]), "ai_cfg": cfg, "ai_ready": ready,
            "ai_info": ai_info, "demo": using_sample(),
        }

    def report_inputs(v):
        """Evidence pack, fix cards and scan id for this vendor's latest scan."""
        dims = latest_dims(v)
        cards = fixes.recommend(dims, v["domain"])
        state = approval_state(v)[0]
        scan_id = None
        if not using_sample():
            with repo.connect(db_path) as conn:
                scans = repo.list_scans(conn, v["id"])
                scan_id = scans[-1]["id"] if scans else None
        login_check = None
        if not using_sample():
            with repo.connect(db_path) as conn:
                login_check = logins.latest(conn, v["id"])
        reverify.apply(cards, latest_reverify(v["id"], scan_id))
        disputes.apply(cards, vendor_disputes(v["id"]))
        return ai_evidence.build(v, dims, cards, state, login_check), cards, scan_id

    @app.route("/vendors/<int:vid>/logins/verify", methods=["POST"])
    def logins_verify(vid):
        """Per-account stolen-login check, for people authorised to check these addresses."""
        if using_sample():
            abort(403)
        v = load_vendor(vid)
        if request.form.get("authorised") != "1":
            return redirect(url_for("vendor_reports", vid=vid, error="Tick the box to confirm you are authorised.") + "#logins")
        import re as _re
        emails = [e for e in _re.split(r"[\s,;]+", request.form.get("emails", "")) if e][:infostealers.MAX_EMAILS]
        if not emails:
            return redirect(url_for("vendor_reports", vid=vid) + "#logins")
        results = infostealers.check_emails(emails, v["domain"])
        with repo.connect(db_path) as conn:
            logins.save(conn, vid, results, request.form.get("checked_by", "").strip()[:120] or None)
        return redirect(url_for("vendor_reports", vid=vid) + "#logins")

    @app.route("/vendors/<int:vid>/reports/generate", methods=["POST"])
    def reports_generate(vid):
        if using_sample():
            abort(403)
        v = load_vendor(vid)
        pack, cards, scan_id = report_inputs(v)
        with repo.connect(db_path) as conn:
            cfg = ai_settings.load(conn)
        result = ai_reports.generate(cfg, pack, cards, v, str(get_locale()), _)
        if result["error"] and all(src == "builtin" for src in result["sources"].values()):
            from urllib.parse import quote
            return redirect(url_for("vendor_reports", vid=vid) + "?error=" + quote(result["error"][:200]))
        with repo.connect(db_path) as conn:
            ai_reports.save(conn, vid, scan_id, result)
        return redirect(url_for("vendor_reports", vid=vid))

    # ---------- Decide: conditional vendor approval ----------
    def approval_state(v):
        if using_sample():
            demo = sample_data.SAMPLE_APPROVALS.get(v["id"])
            if not demo:
                return {"status": "none", "reasons": [], "notes": [], "approval": None, "conditions": [],
                        "scope": None, "open": 0, "overdue": 0, "met": 0}, [], [], []
            state = approvals.evaluate(demo["approval"], demo["conditions"], demo["scope"], v,
                                       today=sample_data.TODAY)
            conds = [{**c, "state": approvals.condition_state(c, sample_data.TODAY)} for c in demo["conditions"]]
            return ({**state, "approval": demo["approval"], "conditions": conds, "scope": demo["scope"]},
                    approvals.suggested_findings(v["dimensions"]), demo["notes"],
                    [{**demo["approval"], "conditions": conds}])
        with repo.connect(db_path) as conn:
            dims = repo.latest_dimensions(conn, v["id"])
            state = approvals.refresh(conn, v, dims)
            return (state, approvals.suggested_findings(dims or {}), approvals.list_notes(conn, v["id"]),
                    approvals.list_approvals(conn, v["id"]))

    @app.route("/vendors/<int:vid>/approval")
    def vendor_approval(vid):
        v = load_vendor(vid)
        state, findings, notes, history = approval_state(v)
        return render_template("vendor_approval.html", v=v, tab="approval", active="vendors", photo="wall",
                               state=state, findings=findings, notes=notes, history=history,
                               error=request.args.get("error"), demo=using_sample(),
                               today=date.today().isoformat())

    def _scope_from(form):
        def pick(key, allowed):
            value = form.get(key)
            if value not in allowed:
                raise ValueError(key)
            return value
        users = form.get("users", "").strip()
        return {"data_class": pick("data_class", approvals.DATA_CLASSES),
                "environment": pick("environment", approvals.ENVIRONMENTS),
                "access": pick("access", approvals.ACCESS_LEVELS),
                "users": int(users) if users.isdigit() else None,
                "purpose": form.get("purpose", "").strip()[:200] or None}

    def _real_vendor(vid):
        if using_sample():
            abort(403)
        return load_vendor(vid)

    @app.route("/vendors/<int:vid>/approval/decide", methods=["POST"])
    def approval_decide(vid):
        v = _real_vendor(vid)
        f = request.form
        try:
            data = _scope_from(f)
        except ValueError:
            return redirect(url_for("vendor_approval", vid=vid, error="scope"))
        decision = f.get("decision")
        rationale = f.get("rationale", "").strip()[:2000]
        decided_by = f.get("decided_by", "").strip()[:120]
        if decision not in approvals.DECISIONS or not rationale or not decided_by:
            return redirect(url_for("vendor_approval", vid=vid, error="missing"))
        conditions = []
        texts, dues, fps = f.getlist("cond_text"), f.getlist("cond_due"), f.getlist("cond_fp")
        with repo.connect(db_path) as conn:
            known = {x["fp"]: x["label"] for x in approvals.suggested_findings(repo.latest_dimensions(conn, vid) or {})}
            for i, text in enumerate(texts):
                text = text.strip()[:300]
                if not text:
                    continue
                fp = fps[i] if i < len(fps) and fps[i] in known else None
                conditions.append({"text": text, "due_date": _iso_or_none(dues[i] if i < len(dues) else ""),
                                   "fingerprint": fp, "finding": known.get(fp)})
            if decision == "conditional" and not conditions:
                return redirect(url_for("vendor_approval", vid=vid, error="conditions"))
            scans = repo.list_scans(conn, vid)
            approvals.record_decision(conn, vid, {**data, "decision": decision, "rationale": rationale,
                                                  "scan_id": scans[-1]["id"] if scans else None,
                                                  "decided_by": decided_by,
                                                  "renewal_date": _iso_or_none(f.get("renewal_date", "")),
                                                  "conditions": conditions}, v)
        return redirect(url_for("vendor_approval", vid=vid) + "#status")

    @app.route("/vendors/<int:vid>/approval/audit")
    def approval_audit(vid):
        """Printable audit record: decision, conditions with proof, findings then and now, notes, history."""
        v = load_vendor(vid)
        state, _findings, notes, history = approval_state(v)
        compare = None
        a = state.get("approval")
        if a and a.get("scan_id") and not using_sample():
            with repo.connect(db_path) as conn:
                compare = approvals.compare_findings(repo.scan_dimensions(conn, a["scan_id"]),
                                                     repo.latest_dimensions(conn, vid))
        return render_template("approval_audit.html", v=v, state=state, notes=notes, history=history,
                               compare=compare, demo=using_sample(), disputes=vendor_disputes(vid),
                               generated=datetime.now().strftime("%Y-%m-%d %H:%M"))

    @app.route("/vendors/<int:vid>/approval/scope", methods=["POST"])
    def approval_scope(vid):
        _real_vendor(vid)
        try:
            data = _scope_from(request.form)
        except ValueError:
            return redirect(url_for("vendor_approval", vid=vid, error="scope"))
        with repo.connect(db_path) as conn:
            approvals.set_scope(conn, vid, data)
        return redirect(url_for("vendor_approval", vid=vid) + "#status")

    @app.route("/vendors/<int:vid>/approval/conditions/<int:cid>", methods=["POST"])
    def approval_condition(vid, cid):
        _real_vendor(vid)
        status = request.form.get("status")
        if status not in ("open", "met", "waived"):
            abort(400)
        with repo.connect(db_path) as conn:
            if approvals.condition_vendor(conn, cid) != vid:
                abort(404)
            note = request.form.get("note", "").strip()[:300] or None
            approvals.set_condition(conn, cid, status, note)
        return redirect(url_for("vendor_approval", vid=vid) + "#conditions")

    @app.route("/vendors/<int:vid>/approval/notes", methods=["POST"])
    def approval_note(vid):
        _real_vendor(vid)
        note = request.form.get("note", "").strip()[:1000]
        if not note:
            return redirect(url_for("vendor_approval", vid=vid, error="note"))
        with repo.connect(db_path) as conn:
            known = {x["fp"]: x["label"] for x in approvals.suggested_findings(repo.latest_dimensions(conn, vid) or {})}
            fp = request.form.get("fp")
            approvals.add_note(conn, vid, note, request.form.get("author", "").strip()[:120],
                               fp if fp in known else None, known.get(fp))
        return redirect(url_for("vendor_approval", vid=vid) + "#notes")

    # ---------- Settings: AI provider (Phase 3) ----------
    @app.before_request
    def same_origin_posts():
        """Refuse form posts sent by other websites (cross-site request forgery).

        The app has no login, so a malicious page could otherwise post to
        localhost and, for example, point the AI at a server it controls.
        """
        if request.method != "POST":
            return None
        source = request.headers.get("Origin") or request.headers.get("Referer")
        if not source:
            return None                      # command-line tools and tests send neither
        from urllib.parse import urlparse
        if urlparse(source).netloc != request.host:
            abort(403)
        return None

    @app.route("/settings", methods=["GET", "POST"])
    def settings_page():
        saved = None
        if request.method == "POST":
            f = request.form
            provider = f.get("provider")
            if provider not in ai_providers.PROVIDERS:
                abort(400)
            with repo.connect(db_path) as conn:
                ai_settings.save(conn, provider, model=f.get("model", ""), api_key=f.get("api_key", ""),
                                 base_url=f.get("base_url") if provider == "ollama" else None,
                                 clear_key=f.get("clear_key") == "1")
            return redirect(url_for("settings_page", saved=1))
        with repo.connect(db_path) as conn:
            info = ai_settings.public(conn)
            sources = source_keys.public(conn)
            alerts_cfg = monitor.public_settings(conn)
        return render_template("settings.html", active="settings", photo="canopy", ai=info, sources=sources,
                               alerts_cfg=alerts_cfg, monitor_running=monitor.is_running(),
                               saved=request.args.get("saved"), error=request.args.get("error"),
                               started=request.args.get("started"))

    @app.route("/settings/alerts", methods=["POST"])
    def settings_alerts():
        try:
            with repo.connect(db_path) as conn:
                monitor.save_settings(conn, request.form)
        except ValueError as e:
            return redirect(url_for("settings_page", error=str(e)) + "#alerts")
        return redirect(url_for("settings_page", saved=1) + "#alerts")

    @app.route("/settings/alerts/test", methods=["POST"])
    def settings_alerts_test():
        with repo.connect(db_path) as conn:
            cfg = monitor.mail_config(conn)
        if not monitor.email_ready(cfg) or not cfg["to"]:
            return jsonify({"ok": False, "message": _("Save the SMTP server, the sender and the default recipient first.")})
        try:
            monitor.send(cfg, cfg["to"], _("GeoThreatLens test email"),
                         _("Email alerts from GeoThreatLens are working. You will receive an email when a vendor's risk rises by more than 10 points, a new critical finding appears, an approval condition is overdue or a renewal is due."))
        except Exception as e:  # noqa: BLE001  shown to the user, who owns the SMTP server
            return jsonify({"ok": False, "message": f"{type(e).__name__}: {e}"[:300]})
        return jsonify({"ok": True, "message": _("Test email sent to %(to)s.", to=cfg["to"])})

    @app.route("/settings/monitor/run", methods=["POST"])
    def settings_monitor_run():
        if not monitor.is_running():
            monitor_in_background(force=request.form.get("all") == "1")
        return redirect(url_for("settings_page", started=1) + "#alerts")

    @app.route("/settings/sources", methods=["POST"])
    def settings_sources():
        f = request.form
        with repo.connect(db_path) as conn:
            for sid in source_keys.SOURCES:
                source_keys.save(conn, sid, api_key=f.get(f"{sid}_key", ""), clear=f.get(f"{sid}_clear") == "1")
        return redirect(url_for("settings_page", saved=1) + "#sources")

    def _form_config():
        f = request.form
        provider = f.get("provider")
        if provider not in ai_providers.PROVIDERS:
            abort(400)
        with repo.connect(db_path) as conn:
            return ai_settings.config_for(conn, provider, model=f.get("model") or None,
                                          base_url=f.get("base_url") or None, api_key=f.get("api_key") or None)

    @app.route("/settings/test", methods=["POST"])
    def settings_test():
        ok, message, ms = ai_providers.test(_form_config())
        return jsonify({"ok": ok, "message": message, "ms": ms})

    @app.route("/settings/models", methods=["POST"])
    def settings_models():
        try:
            return jsonify({"ok": True, "models": ai_providers.list_models(_form_config())})
        except ai_providers.AIError as e:
            return jsonify({"ok": False, "message": str(e), "models": []})

    # ---------- Layer 5: monitoring ----------
    def compare(vid, from_id=None, to_id=None):
        """What changed between two finished scans (default: the last two)."""
        if using_sample():
            return None, []
        with repo.connect(db_path) as conn:
            scans = repo.list_scans(conn, vid)
            if len(scans) < 2:
                return None, scans
            ids = [s["id"] for s in scans]
            to_id = to_id if to_id in ids else ids[-1]
            from_id = from_id if from_id in ids and from_id != to_id else ids[ids.index(to_id) - 1] if ids.index(to_id) > 0 else ids[0]
            if ids.index(from_id) > ids.index(to_id):
                from_id, to_id = to_id, from_id
            result = changes.diff(repo.scan_dimensions(conn, from_id), repo.scan_dimensions(conn, to_id))
        by_id = {s["id"]: s for s in scans}
        result.update({"from": by_id[from_id], "to": by_id[to_id]})
        return result, scans

    @app.route("/vendors/<int:vid>/monitoring")
    def vendor_monitoring(vid):
        v = load_vendor(vid)
        diff, scans = compare(vid, request.args.get("from", type=int), request.args.get("to", type=int))
        notices, alerts_cfg = [], None
        if not using_sample():
            with repo.connect(db_path) as conn:
                notices = monitor.list_alerts(conn, vid)
                alerts_cfg = monitor.public_settings(conn)
        return render_template("vendor_monitoring.html", v=v, tab="monitoring", active="vendors",
                               diff=diff, scans=scans, notices=notices, alerts_cfg=alerts_cfg,
                               alert_kinds=monitor.KINDS)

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
            "technical_score": v["base_score"],
            "weighted_average": v.get("weighted_score"),
            "business_multiplier": v["multiplier"],
            "score_drivers": [{"minimum": d["floor"], "dimension": d["dimension"],
                               "reason": d["reason"] % d["params"]} for d in v.get("drivers", [])],
            "dimensions": {k: {"score": d["score"], "finding": d["finding"]} for k, d in v["dimensions"].items()},
            "last_scan": v["last_scan"],
            "scan_count": v["scan_count"],
            "sample_data": using_sample(),
        }
        state, _f, notes, history = approval_state(v)
        payload["approval"] = approvals.export(state, notes, history)
        payload["recommended_fixes"] = fixes.export(fixes.recommend(latest_dims(v), v["domain"]))
        resp = jsonify(payload)
        resp.headers["Content-Disposition"] = f'attachment; filename="{v["domain"]}-scores.json"'
        return resp

    @app.route("/health")
    def health():
        return jsonify(status="ok", app="GeoThreatLens")

    @app.errorhandler(404)
    def not_found(e):
        return render_template("404.html", photo="canopy"), 404

    return app


def main():
    """Start the app. Same command on Windows, macOS and Linux:  python app.py [--open]"""
    app = create_app()
    host = os.getenv("HOST", "127.0.0.1")
    port = int(os.getenv("PORT", "5000"))
    url = f"http://localhost:{port}"
    if security.exposed(host) and not security.password() and not os.getenv("GEOTHREAT_IN_DOCKER"):
        print("WARNING: HOST is not 127.0.0.1, so other computers may reach this app.\n"
              "         Set APP_PASSWORD in .env to require a password.")

    # --open: launch the browser once (start scripts use this)
    if "--open" in sys.argv and os.environ.get("WERKZEUG_RUN_MAIN") != "true":
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()

    # weekly re-scans and alerts run while the app is open (not in the debug reloader's parent)
    if not app.config["DEBUG"] or os.environ.get("WERKZEUG_RUN_MAIN") == "true":
        m = app.extensions["gtl_monitor"]
        monitor.start(app, m["rescan"], m["base_url"])

    if app.config["DEBUG"]:
        if security.exposed(host):
            # the debugger can run code: never offer it to other computers
            sys.exit("Development mode (DEBUG) only runs on 127.0.0.1. Remove DEBUG or set HOST=127.0.0.1.")
        print(f"Development mode: open {url}")
        # debug is allowed on loopback only (checked above)
        app.run(host=host, port=port, debug=True)  # nosec B201
    else:
        from waitress import serve
        print(f"GeoThreatLens is running at {url}  (press Ctrl+C to stop)")
        serve(app, host=host, port=port, threads=8)


if __name__ == "__main__":
    main()
