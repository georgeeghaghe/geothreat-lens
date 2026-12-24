"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

test_ai_settings.py: AI provider calls (mocked, no network), settings storage, Settings page
"""

import json
import os
import tempfile
import time
import unittest
from unittest.mock import MagicMock, patch

from ai import providers

os.environ.setdefault("GEOTHREAT_OFFLINE", "1")  # tests never reach the internet


def resp(status=200, data=None, text=None):
    r = MagicMock()
    r.status_code = status
    r.json.return_value = data or {}
    r.text = text if text is not None else json.dumps(data or {})
    return r


class ProviderTests(unittest.TestCase):
    def call(self, provider, answer, model="m1", key="sk-test-123456"):
        cfg = {"provider": provider, "model": model, "api_key": key, "base_url": ""}
        with patch("ai.providers.requests.post", return_value=answer) as post:
            text = providers.complete(cfg, "system text", "user text")
        return text, post

    def test_openai_shape(self):
        text, post = self.call("openai", resp(data={"choices": [{"message": {"content": "OK"}}]}))
        self.assertEqual(text, "OK")
        url, kw = post.call_args[0][0], post.call_args[1]
        self.assertTrue(url.endswith("/chat/completions"))
        self.assertEqual(kw["headers"]["Authorization"], "Bearer sk-test-123456")
        self.assertEqual(kw["json"]["temperature"], 0)
        self.assertEqual(kw["json"]["messages"][0]["role"], "system")

    def test_anthropic_shape(self):
        text, post = self.call("anthropic", resp(data={"content": [{"type": "text", "text": "OK"}]}))
        self.assertEqual(text, "OK")
        kw = post.call_args[1]
        self.assertEqual(kw["headers"]["x-api-key"], "sk-test-123456")
        self.assertEqual(kw["json"]["system"], "system text")

    def test_gemini_shape(self):
        text, post = self.call("gemini", resp(data={"candidates": [{"content": {"parts": [{"text": "OK"}]}}]}),
                               model="gemini-x")
        self.assertEqual(text, "OK")
        self.assertIn("/models/gemini-x:generateContent", post.call_args[0][0])

    def test_mistral_and_ollama(self):
        self.assertEqual(self.call("mistral", resp(data={"choices": [{"message": {"content": "OK"}}]}))[0], "OK")
        text, post = self.call("ollama", resp(data={"message": {"content": "OK"}}), key="")
        self.assertEqual(text, "OK")
        self.assertEqual(post.call_args[0][0], "http://localhost:11434/api/chat")
        self.assertEqual(post.call_args[1]["json"]["options"]["temperature"], 0)

    def test_temperature_refused_retries_without_it(self):
        bad = resp(400, {"error": {"message": "Unsupported parameter: temperature"}})
        good = resp(data={"choices": [{"message": {"content": "OK"}}]})
        cfg = {"provider": "openai", "model": "m", "api_key": "sk-test-123456"}
        with patch("ai.providers.requests.post", side_effect=[bad, good]) as post:
            self.assertEqual(providers.complete(cfg, "s", "u"), "OK")
        self.assertNotIn("temperature", post.call_args_list[1][1]["json"])

    def test_errors_are_readable_and_never_show_the_key(self):
        cfg = {"provider": "openai", "model": "m", "api_key": "sk-secret-999999"}
        with patch("ai.providers.requests.post", return_value=resp(401, {"error": {"message": "bad key sk-secret-999999"}})):
            with self.assertRaises(providers.AIError) as e:
                providers.complete(cfg, "s", "u")
        self.assertNotIn("sk-secret", str(e.exception))
        with self.assertRaises(providers.AIError):
            providers.complete({"provider": "openai", "model": "m", "api_key": ""}, "s", "u")

    def test_list_models(self):
        cfg = {"provider": "ollama", "model": "", "api_key": "", "base_url": ""}
        with patch("ai.providers.requests.get", return_value=resp(data={"models": [{"name": "llama3.1:latest"}]})):
            self.assertEqual(providers.list_models(cfg), ["llama3.1:latest"])
        cfg = {"provider": "openai", "model": "", "api_key": "sk-test-123456"}
        data = {"data": [{"id": "gpt-x"}, {"id": "text-embedding-3"}, {"id": "gpt-x-tts"}]}
        with patch("ai.providers.requests.get", return_value=resp(data=data)):
            self.assertEqual(providers.list_models(cfg), ["gpt-x"])

    def test_ollama_not_running(self):
        import requests
        cfg = {"provider": "ollama", "model": "", "api_key": ""}
        with patch("ai.providers.requests.get", side_effect=requests.ConnectionError()):
            with self.assertRaises(providers.AIError) as e:
                providers.list_models(cfg)
        self.assertIn("Ollama", str(e.exception))


class SettingsPageTests(unittest.TestCase):
    def setUp(self):
        fd, self.db = tempfile.mkstemp(suffix=".db")
        os.close(fd)
        import config
        config.Config.DATABASE_PATH = self.db
        self.patch = patch("collectors.breach_watch.refresh_in_background")
        self.patch.start()
        self.env = patch.dict(os.environ, {"OPENAI_API_KEY": ""})
        self.env.start()
        from app import create_app
        self.app = create_app()
        self.c = self.app.test_client()

    def tearDown(self):
        self.patch.stop()
        self.env.stop()
        time.sleep(0.6)
        os.remove(self.db)

    def test_save_masks_key_and_keeps_it(self):
        self.c.post("/settings", data={"provider": "openai", "model": "gpt-x", "api_key": "sk-abcdef-SECRET-7788"})
        page = self.c.get("/settings").get_data(as_text=True)
        self.assertNotIn("SECRET", page)
        self.assertIn("…7788", page)
        self.c.post("/settings", data={"provider": "openai", "model": "gpt-y", "api_key": ""})   # empty keeps key
        from ai import settings as s
        from db import repository as repo
        with repo.connect(self.db) as conn:
            cfg = s.load(conn)
        self.assertEqual(cfg["api_key"], "sk-abcdef-SECRET-7788")
        self.assertEqual(cfg["model"], "gpt-y")
        self.c.post("/settings", data={"provider": "openai", "model": "gpt-y", "clear_key": "1"})
        with repo.connect(self.db) as conn:
            self.assertEqual(s.load(conn)["api_key"], "")

    def test_key_never_in_json_export(self):
        self.c.post("/settings", data={"provider": "openai", "model": "gpt-x", "api_key": "sk-abcdef-SECRET-7788"})
        self.assertNotIn("SECRET", self.c.get("/vendors/1/export.json").get_data(as_text=True))

    def test_test_button_uses_saved_key(self):
        self.c.post("/settings", data={"provider": "openai", "model": "gpt-x", "api_key": "sk-abcdef-SECRET-7788"})
        ok = resp(data={"choices": [{"message": {"content": "OK"}}]})
        with patch("ai.providers.requests.post", return_value=ok) as post:
            r = self.c.post("/settings/test", data={"provider": "openai", "model": "gpt-x"}).get_json()
        self.assertTrue(r["ok"])
        self.assertEqual(post.call_args[1]["headers"]["Authorization"], "Bearer sk-abcdef-SECRET-7788")

    def test_cross_site_post_is_refused(self):
        r = self.c.post("/settings", data={"provider": "ollama", "base_url": "http://evil.example"},
                        headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        r = self.c.post("/settings", data={"provider": "ollama", "model": "llama3.1"},
                        headers={"Origin": "http://localhost"})
        self.assertEqual(r.status_code, 302)


if __name__ == "__main__":
    unittest.main()
