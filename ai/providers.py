"""
GeoThreatLens∞ - AI-powered vendor risk intelligence
Copyright (c) 2026 George Eghaghe
MIT Licence - https://github.com/georgeeghaghe/geothreat-lens

ai/providers.py: one way to call any AI provider

  ollama     free, runs on this computer, no key (default)
  openai     OpenAI API
  anthropic  Claude API
  gemini     Google Gemini API
  mistral    Mistral API

complete(cfg, system, user) returns the model's text. Temperature 0 is asked
for; if a model refuses that parameter the call is repeated once without it.
list_models(cfg) asks the provider which models this key or install can use,
so the app never depends on model names that go out of date.
"""

import time

import requests

TIMEOUT = 120          # local models can be slow on a laptop
LIST_TIMEOUT = 15

PROVIDERS = {
    "ollama": {"name": "Ollama", "local": True, "needs_key": False,
               "default_model": "", "base_url": "http://localhost:11434"},
    "openai": {"name": "OpenAI", "local": False, "needs_key": True,
               "default_model": "gpt-6.2-sol", "base_url": "https://api.openai.com/v1"},
    "anthropic": {"name": "Claude (Anthropic)", "local": False, "needs_key": True,
                  "default_model": "claude-haiku-5-5", "base_url": "https://api.anthropic.com/v1"},
    "gemini": {"name": "Gemini (Google)", "local": False, "needs_key": True,
               "default_model": "gemini-3.8-flash",
               "base_url": "https://generativelanguage.googleapis.com/v1beta"},
    "mistral": {"name": "Mistral", "local": False, "needs_key": True,
                "default_model": "mistral-small-latest", "base_url": "https://api.mistral.ai/v1"},
}


class AIError(Exception):
    """A provider call failed; the message is safe to show (never contains the key)."""


def _base(cfg):
    p = PROVIDERS[cfg["provider"]]
    return (cfg.get("base_url") or p["base_url"]).rstrip("/")


def _error(resp):
    try:
        data = resp.json()
        err = data.get("error")
        if isinstance(err, dict):
            msg = err.get("message") or str(err)
        else:
            msg = err or data.get("message") or resp.text
    except ValueError:
        msg = resp.text
    return f"HTTP {resp.status_code}: {str(msg)[:300]}"


def _post(url, headers, body):
    try:
        resp = requests.post(url, headers=headers, json=body, timeout=TIMEOUT)
    except requests.ConnectionError:
        raise AIError("Could not connect. Is the service running and the address correct?")
    except requests.Timeout:
        raise AIError("The model took too long to answer.")
    return resp


def _with_temperature(send, body, set_temp):
    """Try temperature 0; if the model rejects that parameter, try once without it."""
    resp = send(set_temp(dict(body)))
    if resp.status_code == 400 and "temperature" in resp.text.lower():
        resp = send(body)
    if resp.status_code >= 400:
        if resp.status_code in (401, 403):
            raise AIError("The API key was refused. Check it in Settings.")
        if resp.status_code == 404:
            raise AIError("Model not found. Use 'Load models' to pick one this account can use.")
        if resp.status_code == 429:
            raise AIError("Rate limit or quota reached at the provider. Try again later.")
        raise AIError(_error(resp))
    return resp.json()


def complete(cfg, system, user, max_tokens=4000):
    """Send one system + user message and return the text answer."""
    try:
        return _complete(cfg, system, user, max_tokens)
    except AIError as e:
        key = cfg.get("api_key") or ""
        msg = str(e)
        if len(key) >= 8:
            msg = msg.replace(key, "[key]").replace(key[:12], "[key]")
        raise AIError(msg) from None


def _complete(cfg, system, user, max_tokens):
    provider = cfg.get("provider")
    if provider not in PROVIDERS:
        raise AIError("No AI provider chosen.")
    model = (cfg.get("model") or "").strip()
    if not model:
        raise AIError("No model chosen.")
    key = cfg.get("api_key") or ""
    if PROVIDERS[provider]["needs_key"] and not key:
        raise AIError("This provider needs an API key.")
    base = _base(cfg)

    if provider == "ollama":
        body = {"model": model, "stream": False,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        data = _with_temperature(lambda b: _post(f"{base}/api/chat", {}, b), body,
                                 lambda b: {**b, "options": {"temperature": 0}})
        return (data.get("message") or {}).get("content", "")

    if provider in ("openai", "mistral"):
        body = {"model": model,
                "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}
        headers = {"Authorization": f"Bearer {key}"}
        data = _with_temperature(lambda b: _post(f"{base}/chat/completions", headers, b), body,
                                 lambda b: {**b, "temperature": 0})
        return data["choices"][0]["message"]["content"] or ""

    if provider == "anthropic":
        body = {"model": model, "max_tokens": max_tokens, "system": system,
                "messages": [{"role": "user", "content": user}]}
        headers = {"x-api-key": key, "anthropic-version": "2023-06-01"}
        data = _with_temperature(lambda b: _post(f"{base}/messages", headers, b), body,
                                 lambda b: {**b, "temperature": 0})
        return "".join(part.get("text", "") for part in data.get("content", []) if part.get("type") == "text")

    if provider == "gemini":
        body = {"systemInstruction": {"parts": [{"text": system}]},
                "contents": [{"role": "user", "parts": [{"text": user}]}]}
        headers = {"x-goog-api-key": key}
        data = _with_temperature(lambda b: _post(f"{base}/models/{model}:generateContent", headers, b), body,
                                 lambda b: {**b, "generationConfig": {"temperature": 0}})
        cands = data.get("candidates") or []
        if not cands:
            raise AIError("The model returned no answer.")
        return "".join(p.get("text", "") for p in cands[0].get("content", {}).get("parts", []))

    raise AIError("Unknown provider.")


def list_models(cfg):
    """Model names this install or key can use, sorted."""
    provider = cfg.get("provider")
    if provider not in PROVIDERS:
        raise AIError("No AI provider chosen.")
    key = cfg.get("api_key") or ""
    if PROVIDERS[provider]["needs_key"] and not key:
        raise AIError("Save an API key first.")
    base = _base(cfg)
    url, headers, pick = {
        "ollama": (f"{base}/api/tags", {}, lambda d: [m["name"] for m in d.get("models", [])]),
        "openai": (f"{base}/models", {"Authorization": f"Bearer {key}"},
                   lambda d: [m["id"] for m in d.get("data", [])]),
        "mistral": (f"{base}/models", {"Authorization": f"Bearer {key}"},
                    lambda d: [m["id"] for m in d.get("data", [])]),
        "anthropic": (f"{base}/models?limit=100", {"x-api-key": key, "anthropic-version": "2023-06-01"},
                      lambda d: [m["id"] for m in d.get("data", [])]),
        "gemini": (f"{base}/models?pageSize=200", {"x-goog-api-key": key},
                   lambda d: [m["name"].split("/", 1)[-1] for m in d.get("models", [])
                              if "generateContent" in m.get("supportedGenerationMethods", [])]),
    }[provider]
    try:
        resp = requests.get(url, headers=headers, timeout=LIST_TIMEOUT)
    except requests.ConnectionError:
        if provider == "ollama":
            raise AIError("Ollama is not running. Start the Ollama app, then try again.")
        raise AIError("Could not connect to the provider.")
    except requests.Timeout:
        raise AIError("The provider did not answer in time.")
    if resp.status_code in (401, 403):
        raise AIError("The API key was refused. Check it in Settings.")
    if resp.status_code >= 400:
        raise AIError(_error(resp))
    names = pick(resp.json())
    if provider == "openai":   # keep text models only
        names = [n for n in names if not any(x in n for x in ("embedding", "tts", "whisper", "dall-e", "image",
                                                             "moderation", "transcribe", "realtime", "audio"))]
    return sorted(set(names))


def test(cfg):
    """Ask for a one-word answer and time it. Returns (ok, message, milliseconds)."""
    start = time.monotonic()
    try:
        text = complete(cfg, "You are a connection test. Answer with one word.", "Reply with the word OK.",
                        max_tokens=20)
    except AIError as e:
        return False, str(e), int((time.monotonic() - start) * 1000)
    ms = int((time.monotonic() - start) * 1000)
    return True, (text or "").strip()[:60] or "(empty answer)", ms
