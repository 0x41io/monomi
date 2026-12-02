"""
Any OpenAI-compatible endpoint for --ai (v1.34.0, issue #36).

Claude stays the default. When O33_AI_URL is set, --ai sends the same prompt
to that endpoint's /chat/completions instead: a local model (Ollama, LM Studio,
llama.cpp, vLLM) or a hosted one (Venice, OpenRouter, ...). Three settings,
shared by the OSLO-33 suite so KAIDOKU can read the same ones later:

    O33_AI_URL     base URL, e.g. http://localhost:11434/v1 (Ollama)
    O33_AI_MODEL   the model to ask, e.g. llama3.1:70b (required: there's no
                   reliable "newest model" on an unknown endpoint)
    O33_AI_KEY     the API key, only if the service needs one

Rules, because a scan's hostnames and CVEs go to this endpoint:
- Plain http:// only to this machine (localhost, *.localhost, 127.0.0.0/8,
  ::1). Anywhere else needs https://, or nothing is sent.
- No user:password@ in the URL (the key goes in O33_AI_KEY), no query string.
- Redirects are refused, so the request and its key can't be sent on
  somewhere else.
- The key is never printed, logged or put in a report. The report names the
  model and the host it ran on (model_label), never the path or the key.
- Code decides the findings; the model only writes them up, so it's asked at
  a low temperature.

Plain `requests` (already a dependency), no openai package.
"""

import ipaddress
import os
from urllib.parse import urlsplit

import requests

from monomi.common import USER_AGENT

URL_VAR, MODEL_VAR, KEY_VAR = "O33_AI_URL", "O33_AI_MODEL", "O33_AI_KEY"
TIMEOUT = 300       # seconds: a big local model on a big scan can be slow
TEMPERATURE = 0.2   # the model narrates what code decided; keep it steady


class AIError(RuntimeError):
    """A clear, printable reason --ai can't use the endpoint. Never holds the key."""


def configured(environ=None) -> bool:
    """True when O33_AI_URL is set, so --ai uses it instead of Claude."""
    env = os.environ if environ is None else environ
    return bool(env.get(URL_VAR, "").strip())


def is_this_machine(host: str) -> bool:
    host = host.lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def check_url(url: str) -> str:
    """The base URL without a trailing slash, or AIError saying why it's refused."""
    url = (url or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise AIError(f"{URL_VAR} must be an http(s):// base URL, e.g. http://localhost:11434/v1")
    if parts.username or parts.password:
        raise AIError(f"{URL_VAR} can't hold a user or password: put the key in {KEY_VAR}")
    if parts.query or parts.fragment:
        raise AIError(f"{URL_VAR} can't have a ?query or #fragment: give the base URL only")
    if parts.scheme == "http" and not is_this_machine(parts.hostname):
        raise AIError(f"{URL_VAR} uses plain http:// to {parts.hostname}: scan data would cross "
                      "the network unencrypted. Use https://, or a model on this machine")
    return url.rstrip("/")


def where(url: str) -> str:
    """host[:port] for labels and messages: never the path or anything secret."""
    parts = urlsplit(url)
    return f"{parts.hostname}:{parts.port}" if parts.port else parts.hostname


def settings(environ=None) -> tuple[str, str, str | None]:
    """(base_url, model, key or None), checked. AIError if anything's missing or refused."""
    env = os.environ if environ is None else environ
    base = check_url(env.get(URL_VAR, ""))
    model = env.get(MODEL_VAR, "").strip()
    if not model:
        raise AIError(f"{URL_VAR} is set but {MODEL_VAR} isn't: name the model to ask, "
                      "e.g. export O33_AI_MODEL=llama3.1:70b")
    key = env.get(KEY_VAR, "").strip() or None
    return base, model, key


def ai_name(environ=None) -> str:
    """Who --ai will ask, for the terminal line before it asks: "Claude", or
    the model and host from O33_AI_URL / O33_AI_MODEL (never the key)."""
    if not configured(environ):
        return "Claude"
    try:
        base, model, _ = settings(environ)
        return model_label(model, base)
    except AIError:
        return URL_VAR   # complete() then fails with the full reason


def model_label(model: str, base: str) -> str:
    """What the report header shows: 'llama3.1:70b via localhost:11434'."""
    return f"{model} via {where(base)}"


def headers(key: str | None) -> dict:
    h = {"User-Agent": USER_AGENT, "Content-Type": "application/json"}
    if key:
        h["Authorization"] = f"Bearer {key}"
    return h


def short_body(resp, key: str | None) -> str:
    """The start of an error reply, one line, with the key blanked if it's echoed."""
    text = " ".join((resp.text or "").split())[:200]
    return text.replace(key, "[key]") if key else text


def complete(system: str, user: str, max_tokens: int, environ=None) -> tuple[str, str, bool]:
    """Ask the endpoint. Returns (text, model_label, cut_off)."""
    base, model, key = settings(environ)
    body = {
        "model": model,
        "messages": [{"role": "system", "content": system},
                     {"role": "user", "content": user}],
        "max_tokens": max_tokens,
        "temperature": TEMPERATURE,
    }
    host = where(base)
    try:
        resp = requests.post(f"{base}/chat/completions", json=body, headers=headers(key),
                             timeout=TIMEOUT, allow_redirects=False)
    except requests.Timeout:
        raise AIError(f"{host} didn't answer within {TIMEOUT // 60} minutes") from None
    except requests.ConnectionError:
        raise AIError(f"couldn't reach {host} (is the model server running?)") from None
    except requests.RequestException as e:
        raise AIError(f"the request to {host} failed ({type(e).__name__})") from None

    if 300 <= resp.status_code < 400:
        raise AIError(f"{host} answered with a redirect (HTTP {resp.status_code}); redirects are "
                      f"refused so the key and scan stay where you pointed them: fix {URL_VAR}")
    if resp.status_code in (401, 403):
        raise AIError(f"{host} refused the request (HTTP {resp.status_code}): check {KEY_VAR}")
    if resp.status_code != 200:
        detail = short_body(resp, key)
        raise AIError(f"{host} answered HTTP {resp.status_code}" + (f": {detail}" if detail else ""))
    try:
        choice = resp.json()["choices"][0]
        text = choice["message"]["content"] or ""
    except (ValueError, KeyError, IndexError, TypeError):
        raise AIError(f"{host} didn't answer in the OpenAI chat format "
                      "(is the URL the API's base, ending in /v1?)") from None
    return text, model_label(model, base), choice.get("finish_reason") == "length"


def list_models(environ=None, timeout: int = 10) -> list[str]:
    """GET {base}/models, for doctor: proves the endpoint answers. Sends no scan data."""
    base, _, key = settings(environ)
    host = where(base)
    try:
        resp = requests.get(f"{base}/models", headers=headers(key), timeout=timeout,
                            allow_redirects=False)
    except requests.RequestException:
        raise AIError(f"couldn't reach {host}") from None
    if resp.status_code in (401, 403):
        raise AIError(f"{host} refused the key (HTTP {resp.status_code}): check {KEY_VAR}")
    if resp.status_code != 200:
        raise AIError(f"{host} answered HTTP {resp.status_code} for /models")
    try:
        return [m["id"] for m in resp.json().get("data", [])]
    except (ValueError, KeyError, TypeError, AttributeError):
        raise AIError(f"{host} didn't list models in the OpenAI format") from None
