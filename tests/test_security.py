"""Tests for security.py: encrypted keys, host check, login, headers, safe targets."""

import base64
import os
import sqlite3
import tempfile
import unittest
from unittest import mock

import security
from ai import settings as ai_settings
from collectors import certs

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


class TempKeyFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.env = mock.patch.dict(os.environ, {"GEOTHREAT_KEY_FILE": os.path.join(self.tmp.name, "k", "secret.key")})
        self.env.start()
        security.reset_cipher()

    def tearDown(self):
        self.env.stop()
        security.reset_cipher()
        self.tmp.cleanup()


class SecretsTest(TempKeyFile):
    def db(self):
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE app_meta (key TEXT PRIMARY KEY, value TEXT)")
        return conn

    def test_round_trip_and_key_file_created(self):
        token = security.encrypt("sk-test-1234567890")
        self.assertTrue(token.startswith("enc:v1:"))
        self.assertNotIn("1234567890", token)
        self.assertEqual(security.decrypt(token), "sk-test-1234567890")
        self.assertTrue(os.path.exists(os.environ["GEOTHREAT_KEY_FILE"]))

    def test_saved_key_is_encrypted_in_database(self):
        conn = self.db()
        ai_settings.save(conn, "openai", model="m", api_key="sk-secret-abcdef123456")
        raw = conn.execute("SELECT value FROM app_meta WHERE key='ai.openai.key'").fetchone()["value"]
        self.assertNotIn("sk-secret", raw)
        self.assertEqual(ai_settings.load(conn)["api_key"], "sk-secret-abcdef123456")
        self.assertEqual(ai_settings.public(conn)["providers"]["openai"]["key_hint"], "…3456")

    def test_old_plain_keys_are_encrypted_on_start(self):
        conn = self.db()
        conn.execute("INSERT INTO app_meta VALUES ('ai.provider', 'anthropic'), ('ai.anthropic.key', 'plain-key-99887766')")
        ai_settings.encrypt_saved_keys(conn)
        raw = conn.execute("SELECT value FROM app_meta WHERE key='ai.anthropic.key'").fetchone()["value"]
        self.assertTrue(security.is_encrypted(raw))
        self.assertEqual(ai_settings.load(conn)["api_key"], "plain-key-99887766")

    def test_lost_key_file_means_re_enter_not_crash(self):
        conn = self.db()
        ai_settings.save(conn, "mistral", api_key="mistral-key-11112222")
        os.remove(os.environ["GEOTHREAT_KEY_FILE"])
        security.reset_cipher()
        with mock.patch.dict(os.environ, {"MISTRAL_API_KEY": ""}):
            self.assertEqual(ai_settings.load(conn)["api_key"], "")
            self.assertTrue(ai_settings.public(conn)["providers"]["mistral"]["key_unreadable"])


class HostAndLoginTest(unittest.TestCase):
    def test_host_allowed(self):
        for h in ("localhost", "localhost:5000", "127.0.0.1:8080", "[::1]:5000"):
            self.assertTrue(security.host_allowed(h), h)
        for h in ("evil.example", "evil.example:5000", "192.168.1.20:5000"):
            self.assertFalse(security.host_allowed(h), h)
        with mock.patch.dict(os.environ, {"ALLOWED_HOSTS": "gtl.internal"}):
            self.assertTrue(security.host_allowed("gtl.internal:5000"))

    def test_basic_auth(self):
        good = "Basic " + base64.b64encode(b"any:s3cret").decode()
        bad = "Basic " + base64.b64encode(b"any:wrong").decode()
        with mock.patch.dict(os.environ, {"APP_PASSWORD": "s3cret"}):
            self.assertTrue(security.check_basic_auth(good))
            self.assertFalse(security.check_basic_auth(bad))
            self.assertFalse(security.check_basic_auth(None))
            self.assertFalse(security.check_basic_auth("Basic !!!"))
        with mock.patch.dict(os.environ, {"APP_PASSWORD": ""}):
            self.assertTrue(security.check_basic_auth(None))

    def test_exposed(self):
        self.assertFalse(security.exposed("127.0.0.1"))
        self.assertFalse(security.exposed("localhost"))
        self.assertTrue(security.exposed("0.0.0.0"))


class AppProtectionTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from app import create_app
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        with mock.patch.dict(os.environ, {"DATABASE_PATH": os.path.join(cls.tmp.name, "t.db")}):
            from config import Config
            with mock.patch.object(Config, "DATABASE_PATH", os.path.join(cls.tmp.name, "t.db")), \
                 mock.patch("collectors.breach_watch.refresh_in_background"):
                cls.app = create_app()
        cls.client = cls.app.test_client()

    @classmethod
    def tearDownClass(cls):
        import gc
        gc.collect()  # close leftover SQLite handles; Windows locks open files
        cls.tmp.cleanup()

    def test_headers_and_nonce(self):
        r = self.client.get("/settings")
        csp = r.headers["Content-Security-Policy"]
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)
        self.assertEqual(r.headers["X-Frame-Options"], "DENY")
        self.assertEqual(r.headers["X-Content-Type-Options"], "nosniff")
        nonce = csp.split("'nonce-")[1].split("'")[0]
        html = r.get_data(as_text=True)
        self.assertIn(f'<script nonce="{nonce}">', html)
        self.assertNotIn("onclick=", html)
        self.assertNotIn("<script>", html)

    def test_forms_keep_working_in_browsers(self):
        # "no-referrer" makes browsers send Origin: null on form posts, which the CSRF guard refuses
        self.assertEqual(self.client.get("/").headers["Referrer-Policy"], "same-origin")
        self.assertEqual(self.client.post("/settings", data={"provider": "ollama"},
                                          headers={"Origin": "null"}).status_code, 403)
        self.assertNotEqual(self.client.post("/settings", data={"provider": "ollama"},
                                             headers={"Origin": "http://localhost"}).status_code, 403)

    def test_nonce_changes_every_request(self):
        a = self.client.get("/").headers["Content-Security-Policy"]
        b = self.client.get("/").headers["Content-Security-Policy"]
        self.assertNotEqual(a, b)

    def test_foreign_host_refused(self):
        self.assertEqual(self.client.get("/", headers={"Host": "evil.example"}).status_code, 400)
        self.assertEqual(self.client.get("/", headers={"Host": "localhost:5000"}).status_code, 200)

    def test_password_when_set(self):
        with mock.patch.dict(os.environ, {"APP_PASSWORD": "pw-123"}):
            self.assertEqual(self.client.get("/").status_code, 401)
            self.assertEqual(self.client.get("/health").status_code, 200)
            auth = "Basic " + base64.b64encode(b"x:pw-123").decode()
            self.assertEqual(self.client.get("/", headers={"Authorization": auth}).status_code, 200)

    def test_vendors_page_while_first_scan_running(self):
        import sqlite3
        conn = sqlite3.connect(self.app.config["DATABASE_PATH"])
        conn.execute("INSERT INTO vendors(domain, sector, crown_jewels) VALUES('pending.example', 'Retail', '')")
        conn.commit()
        conn.close()
        self.assertEqual(self.client.get("/vendors").status_code, 200)

    def test_no_inline_handlers_in_templates(self):
        root = os.path.join(os.path.dirname(os.path.dirname(__file__)), "templates")
        for name in os.listdir(root):
            with open(os.path.join(root, name), encoding="utf-8") as fh:
                text = fh.read()
            self.assertNotRegex(text, r"\son(click|change|submit|load)=", name)
            self.assertNotIn("<script>", text, name)


class SafeTargetsTest(unittest.TestCase):
    def fake_dns(self, ip):
        import socket
        fam = socket.AF_INET6 if ":" in ip else socket.AF_INET
        return lambda *a, **k: [(fam, socket.SOCK_STREAM, 6, "", (ip, 443))]

    def test_private_addresses_are_not_contacted(self):
        for ip in ("127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.169.254", "::1", "fd00::1"):
            with mock.patch("socket.getaddrinfo", self.fake_dns(ip)), \
                 mock.patch("socket.socket") as sock:
                row = certs.check_host("portal.vendor.example")
            self.assertEqual(row["status"], "not_public", ip)
            # other threads (e.g. the breach-data refresh) may open their own
            # connections, so only check that nothing went to the private address
            targets = [c.args[0][0] for c in sock.return_value.connect.call_args_list if c.args]
            self.assertNotIn(ip, targets)

    def test_public_address_kept(self):
        with mock.patch("socket.getaddrinfo", self.fake_dns("93.184.216.34")):
            self.assertEqual(security.public_addresses("vendor.example", 443)[0][1][0], "93.184.216.34")

    def test_not_public_is_not_a_problem_count(self):
        with mock.patch.object(certs, "check_host", lambda h: {"host": h, "status": "not_public", "ip": None,
                                                               "cert": None, "error": "x"}):
            res = certs.collect("vendor.example")
        self.assertEqual(res["raw"]["counts"]["not_public"], 1)
        self.assertNotIn("problem", res["finding"])


if __name__ == "__main__":
    unittest.main()
