"""--ai on any OpenAI-compatible endpoint (v1.34.0, issue #36): monomi/llm.py,
analysis.ask() choosing it, and doctor's check. requests is faked: no network."""

import sys
import types

import pytest
import requests

from monomi import analysis, doctor, llm

KEY = "sk-test-SECRET-1234567890"
LOCAL = {"O33_AI_URL": "http://localhost:11434/v1", "O33_AI_MODEL": "llama3.1:70b"}
HOSTED = {"O33_AI_URL": "https://api.example.test/v1/", "O33_AI_MODEL": "big-model", "O33_AI_KEY": KEY}


class Reply:
    def __init__(self, status=200, body=None, text=None):
        self.status_code = status
        self._body = body
        self.text = text if text is not None else ("" if body is None else str(body))

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body


def chat(text="Report [E1].", finish="stop"):
    return Reply(body={"choices": [{"message": {"content": text}, "finish_reason": finish}]})


@pytest.fixture
def post(monkeypatch):
    """Fake requests.post: records the call, answers with `answer` (a Reply or an exception)."""
    seen = {"answer": chat()}

    def fake(url, **kw):
        seen.update(url=url, **kw)
        if isinstance(seen["answer"], Exception):
            raise seen["answer"]
        return seen["answer"]
    monkeypatch.setattr(llm.requests, "post", fake)
    return seen


def use(monkeypatch, env):
    for name in (llm.URL_VAR, llm.MODEL_VAR, llm.KEY_VAR):
        monkeypatch.delenv(name, raising=False)
    for name, value in env.items():
        monkeypatch.setenv(name, value)


# ---------- which backend ----------

def test_not_configured_without_the_url():
    assert not llm.configured({})
    assert not llm.configured({"O33_AI_URL": "  "})
    assert llm.configured(LOCAL)


def test_ai_name_says_who_will_be_asked():
    assert llm.ai_name({}) == "Claude"
    assert llm.ai_name(LOCAL) == "llama3.1:70b via localhost:11434"
    assert llm.ai_name(HOSTED) == "big-model via api.example.test"
    assert llm.ai_name({"O33_AI_URL": "http://localhost:11434/v1"}) == "O33_AI_URL"   # no model: the reason comes next


# ---------- the URL rules ----------

@pytest.mark.parametrize("url", [
    "http://localhost:11434/v1", "http://127.0.0.1:1234/v1", "http://[::1]:8080/v1",
    "http://lab.localhost/v1", "https://api.example.test/v1",
])
def test_allowed_urls(url):
    assert llm.check_url(url + "/") == url


@pytest.mark.parametrize("url, words", [
    ("http://192.168.1.20:11434/v1", "unencrypted"),        # another machine on the LAN: needs https
    ("http://api.example.test/v1", "unencrypted"),
    ("http://localhost.example.test/v1", "unencrypted"),      # looks local, isn't
    ("https://user:pw@api.example.test/v1", "user or password"),
    ("https://api.example.test/v1?key=x", "?query"),
    ("ftp://api.example.test/v1", "http(s)://"),
    ("localhost:11434/v1", "http(s)://"),
    ("", "http(s)://"),
])
def test_refused_urls(url, words):
    with pytest.raises(llm.AIError, match=words.replace("?", r"\?").replace("(", r"\(").replace(")", r"\)")):
        llm.check_url(url)


def test_a_model_must_be_named():
    with pytest.raises(llm.AIError, match="O33_AI_MODEL isn't"):
        llm.settings({"O33_AI_URL": "http://localhost:11434/v1"})


# ---------- the request ----------

def test_the_request_is_openai_chat_format_with_low_temperature(post):
    text, label, cut = llm.complete("SYSTEM", "DATA", 8000, environ=LOCAL)
    assert (text, label, cut) == ("Report [E1].", "llama3.1:70b via localhost:11434", False)
    assert post["url"] == "http://localhost:11434/v1/chat/completions"
    assert post["json"] == {"model": "llama3.1:70b",
                            "messages": [{"role": "system", "content": "SYSTEM"},
                                         {"role": "user", "content": "DATA"}],
                            "max_tokens": 8000, "temperature": llm.TEMPERATURE}
    assert post["allow_redirects"] is False and post["timeout"] == llm.TIMEOUT
    assert "Authorization" not in post["headers"]          # no key set, none sent
    assert post["headers"]["User-Agent"].startswith("oslo33-monomi/")


def test_the_key_goes_only_in_the_header(post):
    llm.complete("S", "D", 100, environ=HOSTED)
    assert post["url"] == "https://api.example.test/v1/chat/completions"   # trailing slash dropped
    assert post["headers"]["Authorization"] == f"Bearer {KEY}"
    assert KEY not in post["url"]


def test_a_cut_off_reply_is_flagged(post):
    post["answer"] = chat("half a rep", finish="length")
    assert llm.complete("S", "D", 100, environ=LOCAL)[2] is True


@pytest.mark.parametrize("answer, words", [
    (Reply(401, text="bad key"), "check O33_AI_KEY"),
    (Reply(302, text=""), "redirect"),
    (Reply(500, text="model not loaded"), "HTTP 500: model not loaded"),
    (Reply(200, text="<html>"), "OpenAI chat format"),
    (Reply(200, body={"error": "nope"}), "OpenAI chat format"),
    (requests.ConnectionError("refused"), "is the model server running"),
    (requests.Timeout("slow"), "didn't answer within 5 minutes"),
])
def test_failures_say_why_in_plain_words(post, answer, words):
    post["answer"] = answer
    with pytest.raises(llm.AIError, match=words):
        llm.complete("S", "D", 100, environ=HOSTED)


def test_the_key_never_shows_in_an_error(post):
    post["answer"] = Reply(400, text=f"invalid key {KEY} for this model")   # a server that echoes it
    with pytest.raises(llm.AIError) as e:
        llm.complete("S", "D", 100, environ=HOSTED)
    assert KEY not in str(e.value) and "[key]" in str(e.value)


def test_nothing_is_sent_when_the_url_is_refused(post):
    with pytest.raises(llm.AIError):
        llm.complete("S", "D", 100, environ={"O33_AI_URL": "http://10.0.0.5/v1", "O33_AI_MODEL": "m"})
    assert "url" not in post


# ---------- analysis.ask(): the switch ----------

def no_anthropic(monkeypatch):
    """Any use of the anthropic package fails the test."""
    fake = types.ModuleType("anthropic")

    def boom(*a, **k):
        raise AssertionError("Claude was called")
    fake.Anthropic = boom
    monkeypatch.setitem(sys.modules, "anthropic", fake)


def test_with_the_url_set_the_report_goes_there_not_to_claude(monkeypatch, post):
    use(monkeypatch, LOCAL)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)   # not needed
    no_anthropic(monkeypatch)
    results = {"target": "example.test", "sources": {}, "subdomains": ["app.example.test"]}
    text, model = analysis.summarize(results)
    assert (text, model) == ("Report [E1].", "llama3.1:70b via localhost:11434")
    assert post["json"]["messages"][0]["content"] == analysis.SYSTEM_PROMPT   # the same prompt Claude gets
    assert '"target": "example.test"' in post["json"]["messages"][1]["content"]


def test_ip_verdict_uses_it_too(monkeypatch, post):
    use(monkeypatch, LOCAL)
    no_anthropic(monkeypatch)
    monkeypatch.setattr(analysis, "ip_payload", lambda r: {"ips": {}})
    assert analysis.ip_verdict({})[1] == "llama3.1:70b via localhost:11434"
    assert post["json"]["messages"][0]["content"] == analysis.IP_SYSTEM_PROMPT
    assert post["json"]["max_tokens"] == 4000


def test_a_cut_off_report_gets_the_same_note_as_claudes(monkeypatch, post):
    use(monkeypatch, LOCAL)
    post["answer"] = chat("half", finish="length")
    assert analysis.ask("S", "D", 100)[0] == "half" + analysis.CUT_OFF_NOTE


def test_without_the_url_it_is_claude_as_before(monkeypatch):
    use(monkeypatch, {})
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="ANTHROPIC_API_KEY is not set.*O33_AI_URL"):
        analysis.ask("S", "D", 100)


# ---------- doctor ----------

def models(monkeypatch, answer):
    def fake(url, **kw):
        if isinstance(answer, Exception):
            raise answer
        return answer
    monkeypatch.setattr(llm.requests, "get", fake)


def test_doctor_checks_the_endpoint_instead_of_the_claude_key(monkeypatch):
    use(monkeypatch, HOSTED)
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    models(monkeypatch, Reply(body={"data": [{"id": "big-model"}, {"id": "other"}]}))
    out = doctor.check_api_key()
    assert [(r["group"], r["status"]) for r in out] == [("AI endpoint", "ok"), ("AI endpoint", "ok")]
    assert out[0]["detail"] == "--ai uses big-model via api.example.test (with O33_AI_KEY)"
    assert all(KEY not in r["detail"] for r in out)


def test_doctor_warns_when_the_model_isnt_listed(monkeypatch):
    models(monkeypatch, Reply(body={"data": [{"id": "llama3.1:8b"}]}))
    out = doctor.check_ai_endpoint(LOCAL)
    assert out[1]["status"] == "warn" and "llama3.1:70b isn't in its model list" in out[1]["detail"]


def test_doctor_warns_when_the_endpoint_is_down(monkeypatch):
    models(monkeypatch, requests.ConnectionError("refused"))
    out = doctor.check_ai_endpoint(LOCAL)
    assert out[0]["status"] == "ok" and out[1]["status"] == "warn"
    assert "couldn't reach localhost:11434" in out[1]["detail"]


def test_doctor_fails_on_refused_settings(monkeypatch):
    out = doctor.check_ai_endpoint({"O33_AI_URL": "http://10.0.0.5/v1", "O33_AI_MODEL": "m"})
    assert len(out) == 1 and out[0]["status"] == "fail" and "unencrypted" in out[0]["detail"]


def test_doctor_doesnt_flag_a_missing_anthropic_package_when_the_url_is_set(monkeypatch):
    use(monkeypatch, LOCAL)
    monkeypatch.setattr(doctor, "read_requirements", lambda path=None: [("requests", "2.0"), ("anthropic", "2.8.0")])
    monkeypatch.setattr(doctor, "installed_version", lambda name: None if name == "anthropic" else "2.34.2")
    assert [r["name"] for r in doctor.check_packages()] == ["packages"]
