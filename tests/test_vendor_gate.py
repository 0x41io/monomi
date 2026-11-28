"""Tests for v1.30 (issue #31): a server named only through CNAMEs outside
the target is "likely a vendor's platform", decided in one place (the gate),
so rule F, the suggestions and the CVE labels all agree.

Hostnames without dots on purpose (the chat app turns dotted names into
links); vendor CNAMEs use the reserved .invalid and .test names.
"""

import pytest

from monomi import gate, internetdb, suggest
from monomi.evidence import build_evidence
from monomi.paths import build_paths

BRAND_IP = "198.51.100.41"
TICKETS_IP = "198.51.100.42"
OWN_IP = "198.51.100.7"


def vendor_scan():
    """The field test's shape: the target's own server (lab, staging) plus two
    hosts that are CNAMEs to vendor platforms no list knows, each on its own IP."""
    return {
        "target": "lab",
        "subdomains": ["lab", "staging", "brand", "tickets"],
        "sources": {"certlog": {"source": "certlog", "subdomains": ["lab", "staging", "brand", "tickets"]}},
        "enrichment": {"hosts": {
            "lab": {"ips": [OWN_IP], "provider": "DigitalOcean", "dns": "live"},
            "staging": {"ips": [OWN_IP], "provider": "DigitalOcean", "dns": "live"},
            "brand": {"ips": [BRAND_IP], "provider": "AWS", "dns": "live",
                      "canonical": "c-4f2a.brandvendor.test"},
            "tickets": {"ips": [TICKETS_IP], "provider": "Google", "dns": "live",
                        "canonical": "customdomain.prod.eventvendor.test"},
        }, "private_ip_hosts": []},
    }


# ---------- the gate ----------

def test_vendor_cnamed_servers_are_not_the_targets_own():
    not_own = gate.not_own_ips(vendor_scan())
    assert not_own[BRAND_IP] == "likely a vendor's platform (named only through a CNAME to brandvendor.test)"
    assert not_own[TICKETS_IP] == "likely a vendor's platform (named only through a CNAME to eventvendor.test)"
    assert OWN_IP not in not_own


def test_one_plain_host_on_the_ip_makes_it_the_targets_server():
    # "Named only through": a host with an A record straight to the IP shows it's theirs
    results = vendor_scan()
    results["enrichment"]["hosts"]["brand-direct"] = {"ips": [BRAND_IP], "provider": "AWS"}
    assert BRAND_IP not in gate.not_own_ips(results)


def test_a_rented_load_balancer_or_a_cname_inside_the_target_stays_own():
    results = vendor_scan()
    results["enrichment"]["hosts"]["brand"]["canonical"] = "web-1a2b.eu-west-1.elb.amazonaws.com"
    results["enrichment"]["hosts"]["tickets"]["canonical"] = "edge.lab"
    not_own = gate.not_own_ips(results)
    assert BRAND_IP not in not_own and TICKETS_IP not in not_own


def test_a_known_vendor_keeps_its_own_name():
    # A list that knows the service names it: the vendor check comes last
    results = vendor_scan()
    results["enrichment"]["hosts"]["brand"]["canonical"] = "lab.wd3.myworkdayjobs.com"
    assert gate.not_own_ips(results)[BRAND_IP].startswith("third-party hosting")


def test_without_a_target_nothing_is_outside():
    results = vendor_scan()
    del results["target"]
    assert gate.vendor_cname_ips(results) == {}


def test_a_private_ip_is_never_counted():
    results = vendor_scan()
    results["enrichment"]["hosts"]["brand"]["private_ips"] = [BRAND_IP]
    assert BRAND_IP not in gate.vendor_cname_ips(results)


# ---------- suggestions ----------

def fingerprint_why(results):
    return next((c["why"] for c in suggest.next_checks(results) if c["flag"] == "--fingerprint"), None)


def test_vendor_hosts_are_never_suggested_for_fingerprinting():
    # The field test: "4 hosts sit on the target's own servers", all of them vendors'
    assert fingerprint_why(vendor_scan()).startswith("2 hosts sit on the target's own servers")
    ports = next(c["why"] for c in suggest.next_checks(vendor_scan()) if c["flag"] == "--ports")
    assert ports.startswith("1 IP is a server of the target's own")


def test_only_vendor_hosts_means_no_active_suggestion():
    results = vendor_scan()
    for h in ("lab", "staging"):
        del results["enrichment"]["hosts"][h]
    flags = [c["flag"] for c in suggest.next_checks(results)]
    assert "--fingerprint" not in flags and "--ports" not in flags


def test_without_the_vendor_check_the_vendor_hosts_were_suggested(monkeypatch):
    # The removal test: how the field test looked before v1.30
    monkeypatch.setattr(gate, "vendor_cname_ips", lambda results: {})
    assert fingerprint_why(vendor_scan()).startswith("4 hosts sit on the target's own servers")


# ---------- CVE labels ----------

# Public IPs here: Monomi skips documentation IPs (198.51.100.x) before Shodan
PUBLIC = {OWN_IP: "3.3.3.7", BRAND_IP: "3.3.3.41", TICKETS_IP: "3.3.3.42"}


def lookup_with_cves(monkeypatch, **kw):
    """Shodan has a CVE (and Redis open) on the brand vendor's server only."""
    vendor = {"ports": [443, 6379], "vulns": ["CVE-2099-0007"], "tags": [], "cpes": []}
    monkeypatch.setattr(internetdb, "lookup_one",
                        lambda ip: dict(vendor) if ip == PUBLIC[BRAND_IP] else None)
    enrichment = vendor_scan()["enrichment"]
    for h in enrichment["hosts"].values():
        h["ips"] = [PUBLIC[ip] for ip in h["ips"]]
    enrichment["ip_info"] = {ip: {"provider": "AWS"} for ip in PUBLIC.values()}
    return internetdb.lookup(enrichment, **kw)


def test_cves_on_a_vendor_server_are_not_the_targets(monkeypatch):
    result = lookup_with_cves(monkeypatch, target="lab")
    brand = result["ips"][PUBLIC[BRAND_IP]]
    assert brand["not_own"] == "likely a vendor's platform (named only through a CNAME to brandvendor.test)"
    assert not internetdb.is_own(brand)
    assert result["unique_cves"] == [] and result["risky"] == []


def test_without_a_target_the_vendor_cves_were_the_targets(monkeypatch):
    # The removal test: lookup() as it was called before v1.30 (no target),
    # the 76 CVEs 0x41 listed under the target as PATCH NOW
    result = lookup_with_cves(monkeypatch)
    assert internetdb.is_own(result["ips"][PUBLIC[BRAND_IP]])
    assert result["unique_cves"] == ["CVE-2099-0007"]
    assert result["risky"] == [(PUBLIC[BRAND_IP], ["6379/Redis"])]


# ---------- the path rules ----------

def with_exposure(results):
    """Shodan lists a CVE on the brand vendor's server."""
    results["exposure"] = {"ips": {BRAND_IP: {
        "shared_edge": False, "hosts": ["brand"], "ports": [80, 443], "tags": [], "risky": [],
        "vulns": ["CVE-2099-0008"]}}}
    return results


def run(results):
    ev = build_evidence(results)
    return build_paths(results, ev)


def test_cves_on_a_vendor_server_are_set_aside_naming_the_vendor():
    out = run(with_exposure(vendor_scan()))
    assert not any(BRAND_IP in p["title"] for p in out["paths"] + out["leads"])
    aside = [p for p in out["set_aside"] if BRAND_IP in p["title"]]
    assert aside and aside[0]["gate"]["failed"][0]["check"] == 2
    assert "named only through a CNAME to brandvendor.test" in aside[0]["why"]


def test_without_the_vendor_check_its_cves_were_an_attack_path(monkeypatch):
    # The removal test: the "Exploit known flaws" path 0x41 listed as PATCH NOW
    monkeypatch.setattr(gate, "vendor_cname_ips", lambda results: {})
    out = run(with_exposure(vendor_scan()))
    assert any(p["title"] == f"Exploit known flaws on {BRAND_IP}" for p in out["paths"])


def test_a_file_on_a_vendor_server_is_set_aside():
    # Like third-party hosting: the vendor's platform serves it, not the target's server
    results = vendor_scan()
    results["content"] = {"hosts": {"brand": {
        "host": "brand", "scheme": "https", "leads": [], "untrusted": [], "calibration": [404, 404, 404],
        "tried": 155, "requests": 158, "stopped": None, "https_error": None,
        "collected_at": "2026-11-28T00:00:00Z",
        "found": [{"path": "/.git/HEAD", "url": "https://brand/.git/HEAD", "kind": "git_head",
                   "severity": "source", "what": "a Git HEAD file", "status": 200}]}}}
    out = run(results)
    [p] = [p for p in out["paths"] + out["leads"] + out["set_aside"] if p["rule"] == "exposed_file"]
    assert p in out["set_aside"] and p["gate"]["failed"][0]["name"] == "the target's own"


# ---------- MCP: enrich_hosts and check_ports take the domain ----------

def fake_enrich(monkeypatch):
    from monomi import mcp_server
    hosts = vendor_scan()["enrichment"]["hosts"]
    monkeypatch.setattr(mcp_server, "enrich", lambda checked: {
        "hosts": {h: dict(hosts[h]) for h in checked}, "private_ip_hosts": [], "resolved": len(checked)})
    return mcp_server


def mcp_fingerprint_why(result):
    return next((c["why"] for c in result["next_checks"] if c.get("mcp_tool") == "fingerprint_hosts"), None)


def test_enrich_hosts_with_the_domain_leaves_vendor_hosts_out(monkeypatch, tmp_path):
    monkeypatch.setenv("MONOMI_HOME", str(tmp_path))
    mcp_server = fake_enrich(monkeypatch)
    result = mcp_server.enrich_hosts(["lab", "staging", "brand", "tickets"], domain="Lab.")
    assert result["vendor_check"].startswith("on: ")
    assert mcp_fingerprint_why(result).startswith("2 hosts sit on the target's own servers")


def test_enrich_hosts_without_the_domain_says_the_check_was_skipped(monkeypatch, tmp_path):
    # Honest status: the old count comes back, and the reply says why
    monkeypatch.setenv("MONOMI_HOME", str(tmp_path))
    mcp_server = fake_enrich(monkeypatch)
    result = mcp_server.enrich_hosts(["lab", "staging", "brand", "tickets"])
    assert result["vendor_check"].startswith("skipped: no domain given")
    assert mcp_fingerprint_why(result).startswith("4 hosts sit on the target's own servers")


def test_check_ports_hands_the_domain_to_the_cve_labels(monkeypatch, tmp_path):
    monkeypatch.setenv("MONOMI_HOME", str(tmp_path))
    mcp_server = fake_enrich(monkeypatch)
    seen = []

    def lookup(enrichment, target=""):
        seen.append(target)
        return {"ips": {}, "nothing_seen": {}, "checked": 0, "errors": 0, "skipped": 0,
                "unique_cves": [], "risky": []}
    monkeypatch.setattr(mcp_server.internetdb, "lookup", lookup)
    result = mcp_server.check_ports(["lab", "brand"], domain="lab")
    assert seen == ["lab"] and result["vendor_check"].startswith("on: ")


# ---------- v1.30, from the Wells Fargo run: the target's own servers stay its own ----------

def bank_scan():
    """Like Wells Fargo: safetrans is a CNAME to Akamai GTM (DNS only) and
    brand a CNAME to a vendor no list knows, but brand's IP is on a network
    named for the target. www sits behind a CDN; brand answers web requests."""
    results = vendor_scan()
    results["target"] = "wfbank"
    hosts = results["enrichment"]["hosts"]
    hosts["safetrans"] = {"ips": ["198.51.100.51"], "provider": "unknown", "dns": "live",
                          "canonical": "safetrans.d04-adcs-wfbank.akadns.net"}
    hosts["www"] = {"ips": ["203.0.113.9"], "provider": "Cloudflare", "dns": "live"}
    results["subdomains"] += ["safetrans", "www"]
    results["sources"]["certlog"]["subdomains"] = list(results["subdomains"])
    results["enrichment"]["ip_info"] = {BRAND_IP: {"provider": "WFBANK-10837", "as_name": "WFBANK-10837"}}
    results["fingerprint"] = {"hosts": {"brand": {
        "collected_at": None, "status": 200, "header_issues": [],
        "techs": [{"tech": "nginx", "version": None, "evidence": "Server header"}]}}}
    return results


def test_a_cname_to_dns_steering_is_still_the_targets_server():
    assert internetdb.dns_steering_from_cname(["x.d04-adcs-wells.akadns.net"])[0] == "Akamai Global Traffic Management"
    assert internetdb.dns_steering_from_cname(["evilakadns.net"]) is None   # a dot first: someone else's domain
    assert "198.51.100.51" not in gate.not_own_ips(bank_scan())


def test_without_the_steering_list_akamai_gtm_was_a_vendor(monkeypatch):
    # The removal test: how the Wells Fargo run looked (safetrans set aside)
    monkeypatch.setattr(internetdb, "DNS_STEERING_CNAMES", [])
    assert gate.not_own_ips(bank_scan())["198.51.100.51"].startswith("likely a vendor's platform")


def test_a_server_on_the_targets_own_network_is_never_a_vendors():
    results = bank_scan()
    assert gate.on_target_network(results, BRAND_IP)
    assert BRAND_IP not in gate.not_own_ips(results)
    # the ticket vendor's IP has no network owner named for the target: still a vendor's
    assert gate.not_own_ips(results)[TICKETS_IP].startswith("likely a vendor's platform")


def test_without_the_owner_check_the_targets_server_was_a_vendor(monkeypatch):
    # The removal test: the network owner is what keeps it the target's
    monkeypatch.setattr(gate, "on_target_network", lambda results, ip, host=None: False)
    assert gate.not_own_ips(bank_scan())[BRAND_IP].startswith("likely a vendor's platform")


def test_a_short_target_name_never_matches_a_network_owner():
    results = bank_scan()
    results["target"] = "wf"
    results["enrichment"]["ip_info"][BRAND_IP]["provider"] = "WF-NETWORKS"
    assert not gate.on_target_network(results, BRAND_IP)


def test_around_the_cdn_keeps_the_targets_own_server_as_an_origin():
    # Rule F asks the gate (v1.30): brand's server is an origin to try, not set aside
    out = run(bank_scan())
    leads = [p for p in out["leads"] if p["rule"] == "around_cdn"]
    assert leads and BRAND_IP in leads[0]["targets"]["ips"]
    assert not any(BRAND_IP in p["targets"].get("ips", []) for p in out["set_aside"])


# ---------- v1.30.2: the Whatnot vendors, named; one line for vendor servers ----------

@pytest.mark.parametrize("cname,vendor", [
    ("c-b8f45843711476ab038763b00f005af7.frontify.com", "Frontify"),
    ("mx0a-0084ab01.pphosted.com", "Proofpoint"),
    ("custom.salesloft.com", "Salesloft"),
    ("customdomain.prod.swoogo.net", "Swoogo")])
def test_the_whatnot_vendors_are_named_outright(cname, vendor):
    assert internetdb.third_party_from_cname([cname])[0] == vendor
    results = vendor_scan()
    results["enrichment"]["hosts"]["brand"]["canonical"] = cname
    assert gate.not_own_ips(results)[BRAND_IP] == f"third-party hosting ({vendor})"


def test_vendor_servers_share_one_short_phrase():
    from monomi.ui import not_own_kinds
    why = "likely a vendor's platform (named only through a CNAME to {})"
    reasons = [why.format("frontify.com"), why.format("swoogo.net"), why.format("frontify.com"),
               "third-party hosting (Squarespace)", "third-party hosting (Squarespace)"]
    assert not_own_kinds(reasons) == ("likely vendors' platforms (named only through CNAMEs to frontify.com, "
                                      "swoogo.net); third-party hosting (Squarespace)")
    assert not_own_kinds([why.format("akadns.net")]) == why.format("akadns.net")   # one keeps its own words
