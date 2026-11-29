"""The v1.32 subdomain sources (issue #35): subdomain.center, HackerTarget,
AnubisDB. Fake HTTP answers only: no test reaches the real services."""

import pytest
import requests

from monomi import cli
from monomi.collectors import anubis, hackertarget, pacing, subcenter

# conftest.py switches fetch_raw off for every test; keep the real ones
REAL = {anubis: anubis.fetch_raw, hackertarget: hackertarget.fetch_raw, subcenter: subcenter.fetch_raw}
D = "example.test"


class Resp:
    def __init__(self, status=200, body=None, text="", headers=None):
        self.status_code = status
        self._body = body
        self.text = text
        self.headers = headers or {}

    def json(self):
        if self._body is None:
            raise ValueError("not JSON")
        return self._body


def web(monkeypatch, *answers):
    """Each requests.get returns the next answer. Returns the calls made."""
    calls, queue = [], list(answers)

    def get(url, params=None, headers=None, timeout=None):
        calls.append({"url": url, "params": params or {}, "headers": headers or {}})
        return queue.pop(0)
    monkeypatch.setattr(requests, "get", get)
    return calls


@pytest.fixture
def real(monkeypatch):
    for module, fn in REAL.items():
        monkeypatch.setattr(module, "fetch_raw", fn)


# ---------- subdomain.center ----------

def test_subcenter_keyless_sample_is_partial(monkeypatch, real):
    monkeypatch.delenv(subcenter.KEY_VAR, raising=False)
    calls = web(monkeypatch, Resp(body=["a.example.test", "B.example.test", "x.other.test", 7],
                                  headers={"X-Truncated": "true"}))
    r = subcenter.collect(D)
    assert r["subdomains"] == ["a.example.test", "b.example.test"] and r["names_seen"] == 3
    assert r["partial"] == "returned a random sample of 3 names (the keyless limit)"
    assert r["sampled"] is True
    assert calls[0]["params"] == {"domain": D} and "X-API-Key" not in calls[0]["headers"]


def test_subcenter_short_keyless_list_is_complete(monkeypatch, real):
    monkeypatch.delenv(subcenter.KEY_VAR, raising=False)
    web(monkeypatch, Resp(body=["a.example.test"]))
    r = subcenter.collect(D)
    assert r["partial"] is None and r["sampled"] is False


def test_subcenter_with_a_key_reads_every_page(monkeypatch, real):
    monkeypatch.setenv(subcenter.KEY_VAR, "k")
    calls = web(monkeypatch,
                Resp(body=["a.example.test"], headers={"X-Truncated": "true", "X-Next-Offset": "1"}),
                Resp(body=["b.example.test"], headers={"X-Truncated": "false"}))
    r = subcenter.collect(D)
    assert r["subdomains"] == ["a.example.test", "b.example.test"] and r["partial"] is None and r["keyed"]
    assert r["sampled"] is False                 # a key gets the whole list
    assert calls[0]["headers"]["X-API-Key"] == "k" and calls[1]["params"]["offset"] == 1


def test_subcenter_429_cools_down(monkeypatch, real):
    web(monkeypatch, Resp(status=429, headers={"Retry-After": "90"}))
    with pytest.raises(RuntimeError, match="rate limit"):
        subcenter.collect(D)
    assert pacing.SUBDOMAIN_CENTER.status()["cooldown_until"] is not None


@pytest.mark.parametrize("answer, words", [(Resp(status=503), "HTTP 503"),
                                           (Resp(body={"error": "x"}), "without a list"),
                                           (Resp(text="<html>"), "invalid JSON")])
def test_subcenter_bad_answers_fail_the_source(monkeypatch, real, answer, words):
    web(monkeypatch, answer)
    with pytest.raises(RuntimeError, match=words):
        subcenter.collect(D)


# ---------- HackerTarget ----------

def test_hackertarget_reads_host_address_lines(monkeypatch, real):
    calls = web(monkeypatch, Resp(text="www.example.test,93.184.216.34\nAPI.example.test,93.184.216.35\n"
                                       "mail.other.test,1.2.3.4\n"))
    r = hackertarget.collect(D)
    assert r["subdomains"] == ["api.example.test", "www.example.test"] and r["records_seen"] == 3
    assert r["partial"] is None and calls[0]["params"] == {"q": D}


def test_hackertarget_quota_message_is_a_failure_and_cools_down(monkeypatch, real):
    web(monkeypatch, Resp(text="API count exceeded - Increase Quota with Membership"))
    with pytest.raises(RuntimeError, match="free daily limit"):
        hackertarget.collect(D)
    assert pacing.HACKERTARGET.status()["cooldown_until"] is not None


def test_hackertarget_no_records_is_an_empty_list(monkeypatch, real):
    web(monkeypatch, Resp(text="No records found"))
    assert hackertarget.collect(D)["subdomains"] == []


def test_hackertarget_other_text_is_reported_not_guessed(monkeypatch, real):
    web(monkeypatch, Resp(text="error check your search parameter"))
    with pytest.raises(RuntimeError, match="answered: error check your search parameter"):
        hackertarget.collect(D)


def test_hackertarget_free_cap_is_partial(monkeypatch, real):
    rows = "\n".join(f"h{i}.example.test,93.184.216.34" for i in range(hackertarget.FREE_CAP))
    web(monkeypatch, Resp(text=rows))
    assert hackertarget.collect(D)["partial"] == "stopped at its free 500-result limit"


def test_hackertarget_keeps_5_of_the_50_daily_requests(monkeypatch, real):
    for _ in range(45):
        pacing.HACKERTARGET.acquire(max_wait=0)
    with pytest.raises(pacing.Paced, match=r"45 requests per day"):
        hackertarget.collect(D)


# ---------- AnubisDB ----------

@pytest.mark.parametrize("body", [["a.example.test"], {"subdomains": ["a.example.test"]}])
def test_anubis_reads_a_list_or_an_object_holding_one(monkeypatch, real, body):
    calls = web(monkeypatch, Resp(body=body))
    assert anubis.collect(D)["subdomains"] == ["a.example.test"]
    assert calls[0]["url"] == "https://anubisdb.com/subdomains/example.test"


def test_anubis_404_means_nothing_known(monkeypatch, real):
    web(monkeypatch, Resp(status=404))
    assert anubis.collect(D)["subdomains"] == []


def test_anubis_unknown_shape_is_reported(monkeypatch, real):
    web(monkeypatch, Resp(body={"count": 3}))
    with pytest.raises(RuntimeError, match="without a list"):
        anubis.collect(D)


# ---------- in a scan ----------

def test_all_seven_sources_run_and_are_shown(monkeypatch, capsys):
    def fake(name, **extra):
        return lambda domain, **kw: {"source": name, "collected_at": "t", "subdomain_count": 1,
                                     "subdomains": [f"{name.replace('.', '-')}.example.test"], **extra}
    monkeypatch.setattr(cli.crtsh, "collect", fake("crt.sh", certificates_seen=1))
    monkeypatch.setattr(cli.crtsh_db, "collect", fake("crt.sh database", certificates_seen=1))
    monkeypatch.setattr(cli.certspotter, "collect", fake("certspotter", certificates_seen=1))
    monkeypatch.setattr(cli.otx, "collect", fake("otx", records_seen=1))
    monkeypatch.setattr(cli.subcenter, "collect", fake("subdomain.center", names_seen=500,
                                                       partial="returned a random sample of 500 names"))
    monkeypatch.setattr(cli.hackertarget, "collect", fake("hackertarget", records_seen=4))
    monkeypatch.setattr(cli.anubis, "collect", fake("anubisdb", names_seen=2))
    results = {"sources": {}, "errors": {}}
    cli.collect_ct(results, D)
    assert set(results["sources"]) == {"crt.sh", "crt.sh database", "certspotter", "otx",
                                       "subdomain.center", "hackertarget", "anubisdb"}
    out = capsys.readouterr().out
    assert "subdomain.center: 500 names listed -> 1 hostnames" in out
    assert "HackerTarget: 4 passive DNS records -> 1 hostnames" in out
    assert "AnubisDB: 2 names listed -> 1 hostnames" in out
    assert "subdomain.center returned a random sample of 500 names, so its list may be incomplete" in out


def test_a_sampled_list_never_marks_hosts_gone():
    results = {"sources": {"subdomain.center": {"source": "subdomain.center", "subdomains": ["a.example.test"],
                                                "partial": "returned a random sample of 500 names"}},
               "errors": {}}
    fresh, partial, notes = cli.history_input(results)
    assert "subdomain.center" not in fresh and partial["subdomain.center"] == ["a.example.test"]


def test_a_failed_new_source_uses_its_saved_copy(monkeypatch, saved_dir):
    from monomi.collectors import saved
    saved.save(D, {"source": "hackertarget", "collected_at": "2026-11-28T00:00:00+00:00", "domain": D,
                   "records_seen": 1, "subdomain_count": 1, "subdomains": ["old.example.test"]})

    def down(domain, **kw):
        raise RuntimeError("down")
    for module in (cli.crtsh, cli.crtsh_db, cli.certspotter):   # OTX and the v1.32 ones are off already
        monkeypatch.setattr(module, "collect", down)
    results = {"sources": {}, "errors": {}}
    cli.collect_ct(results, D)        # every source fails
    assert results["sources"]["hackertarget"]["subdomains"] == ["old.example.test"]
    assert results["sources"]["hackertarget"]["from_saved"] is True


# ---------- mail platforms are the vendor's servers (v1.32) ----------

@pytest.mark.parametrize("as_name, nice", [("SENDGRID - SendGrid, Inc., US", "SendGrid"),
                                           ("PROOFPOINT-ASN-US-EAST - Proofpoint, Inc., US", "Proofpoint")])
def test_mail_platform_networks_are_named(as_name, nice):
    from monomi import enrich
    assert enrich.friendly_name(as_name) == nice


def test_a_hosts_a_record_onto_sendgrid_is_not_the_targets_server():
    # o1.ptr2022.<target> points straight at a SendGrid address (no CNAME): the
    # vendor's sending server, so never a --ports / --fingerprint target or a side door
    from monomi import gate, suggest
    results = {"target": D, "subdomains": ["o1.ptr2022.example.test", "app.example.test"],
               "enrichment": {"hosts": {
                   "o1.ptr2022.example.test": {"ips": ["93.184.216.50"], "provider": "SendGrid"},
                   "app.example.test": {"ips": ["93.184.216.34"], "provider": "AWS"}}}}
    assert gate.not_own_ips(results)["93.184.216.50"] == "third-party hosting (SendGrid)"
    assert suggest._own_ips(results) == {"93.184.216.34": ["app.example.test"]}
    fingerprint = next(c for c in suggest.next_checks(results) if c["flag"] == "--fingerprint")
    assert fingerprint["why"].startswith("1 host sits on the target's own servers")


# ---------- live hosts per source (v1.32.1) ----------

def test_source_value_counts_live_and_only_here():
    results = {"sources": {
        "certspotter": {"subdomains": ["a.example.test", "b.example.test", "dead.example.test"]},
        "subdomain.center": {"subdomains": ["a.example.test", "c.example.test", "x1.example.test",
                                            "x2.example.test", "wild.example.test"]},
        "reverse DNS": {"subdomains": ["c.example.test"]}}}
    data = {"hosts": {"a.example.test": {"ips": ["93.184.216.34"]}, "b.example.test": {"ips": ["93.184.216.35"]},
                      "c.example.test": {"ips": ["93.184.216.36"]}, "dead.example.test": {"ips": []},
                      "x1.example.test": {"ips": []}, "x2.example.test": {"ips": []}}}
    # wild.example.test isn't in hosts: set aside as wildcard-only, never live
    assert cli.source_value(results, data) == {
        "certspotter": {"names": 3, "live": 2, "only": 1},          # b only here
        "subdomain.center": {"names": 5, "live": 2, "only": 0},     # c is also reverse DNS's
        "reverse DNS": {"names": 1, "live": 1, "only": 0}}


def test_source_value_is_printed_most_live_first(capsys):
    cli.show_source_value({"subdomain.center": {"names": 247, "live": 40, "only": 12},
                           "certspotter": {"names": 51, "live": 45, "only": 0},
                           "parent name": {"names": 8, "live": 8, "only": 8}})
    lines = [line.strip() for line in capsys.readouterr().out.splitlines() if " live" in line]
    assert lines == ["Cert Spotter      45 of 51 live",
                     "subdomain.center  40 of 247 live, 12 only here",
                     "parent names      8 of 8 live, 8 only here"]


def test_one_source_prints_nothing(capsys):
    cli.show_source_value({"certspotter": {"names": 3, "live": 2, "only": 2}})
    assert capsys.readouterr().out == ""


def test_source_value_is_saved_in_the_enrichment(monkeypatch):
    monkeypatch.setattr(cli.enrich, "enrich", lambda hosts: {
        "hosts": {h: {"ips": ["93.184.216.34"], "provider": "Example", "country": "US"} for h in hosts},
        "asn_error": None, "resolved": len(hosts), "unique_ips": 1, "providers": {"Example": len(hosts)},
        "private_ip_hosts": []})
    results = {"target": D, "subdomains": ["a.example.test", "b.example.test"],
               "sources": {"certspotter": {"subdomains": ["a.example.test"]},
                           "hackertarget": {"subdomains": ["a.example.test", "b.example.test"]}}}
    data = cli.run_enrich(results, ports_on=False)
    assert results["enrichment"]["by_source"]["hackertarget"] == {"names": 2, "live": 2, "only": 1}
    assert data is results["enrichment"]
