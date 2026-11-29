"""Parent names and reverse DNS (v1.31.0, issue #35): more of the target's
own hosts from the ones already found, DNS lookups only, one round."""

import pytest

from monomi import cli, evidence, expand

D = "example.test"


def dns(table):
    """A fake RESOLVE: {name: [ips]}; any other name doesn't resolve.
    Records every batch of names it was asked about."""
    asked = []

    def resolve(names):
        asked.append(list(names))
        return {n: {"ips": table.get(n, []), "canonical": None} for n in names}
    resolve.asked = asked
    return resolve


# ---------- parent names ----------

def test_parent_candidates_walk_up_to_the_target():
    got = expand.parent_candidates(["a.b.c.example.test", "www.example.test", "example.test"], D)
    assert got == {"b.c.example.test": "a.b.c.example.test", "c.example.test": "a.b.c.example.test"}


def test_parent_candidates_skip_names_already_found_and_other_domains():
    got = expand.parent_candidates(["a.b.example.test", "b.example.test", "x.y.other.test"], D)
    assert got == {"example.test": "a.b.example.test"}   # b. already found; other.test never walked


def test_parent_candidates_name_the_same_child_every_run():
    hosts = ["z.b.example.test", "a.b.example.test"]
    assert expand.parent_candidates(hosts, D)["b.example.test"] == "a.b.example.test"
    assert expand.parent_candidates(list(reversed(hosts)), D)["b.example.test"] == "a.b.example.test"


def test_a_parent_counts_only_if_it_resolves(monkeypatch):
    # b.example.test "exists" in DNS (it has a child) but has no address: not a host
    monkeypatch.setattr(expand, "RESOLVE", dns({"c.example.test": ["203.0.113.5"]}))
    r = expand.find_parents(["a.b.example.test", "a.c.example.test", "example.test"], D)
    assert r["found"] == {"c.example.test": "a parent name of a.c.example.test, and it resolves to 203.0.113.5"}
    assert r["checked"] == 2 and r["notes"] == []


def test_parents_are_capped_and_the_cut_is_said(monkeypatch):
    monkeypatch.setattr(expand, "MAX_PARENTS", 2)
    resolve = dns({})
    monkeypatch.setattr(expand, "RESOLVE", resolve)
    r = expand.find_parents(["x.p1.example.test", "x.p2.example.test", "x.p3.example.test", "example.test"], D)
    assert r["checked"] == 2 and len(resolve.asked[0]) == 2
    assert r["notes"] == ["1 more parent names not looked up (over the 2 limit)"]


def test_no_parents_means_no_lookup(monkeypatch):
    resolve = dns({})
    monkeypatch.setattr(expand, "RESOLVE", resolve)
    assert expand.find_parents(["example.test"], D)["checked"] == 0
    assert resolve.asked == []


# ---------- reverse DNS ----------

def test_reverse_dns_name_counts_only_if_it_resolves_back(monkeypatch):
    monkeypatch.setattr(expand, "RESOLVE", dns({
        "www.example.test": ["93.184.216.34", "93.184.216.35"],
        "mail.example.test": ["93.184.216.34"],          # resolves back: confirmed
        "spoof.example.test": ["192.0.2.99"]}))          # points elsewhere: not confirmed
    monkeypatch.setattr(expand, "PTR", {"93.184.216.34": "mail.example.test",
                                        "93.184.216.35": "spoof.example.test"}.get)
    r = expand.find_reverse(["www.example.test"], D)
    assert r["found"] == {"mail.example.test": "the reverse DNS name of 93.184.216.34 (an address of "
                                               "www.example.test), and it resolves back to 93.184.216.34"}
    assert r["checked"] == 2 and r["unconfirmed"] == 1


def test_reverse_dns_keeps_only_names_under_the_target(monkeypatch):
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34"],
                                                "ec2-198-51-100-1.compute.cloud.test": ["93.184.216.34"]}))
    monkeypatch.setattr(expand, "PTR", lambda ip: "ec2-198-51-100-1.compute.cloud.test")
    r = expand.find_reverse(["www.example.test"], D)
    assert r["found"] == {} and r["unconfirmed"] == 0


def test_reverse_dns_skips_private_addresses_and_known_names(monkeypatch):
    asked = []
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["10.0.0.5", "93.184.216.34"]}))
    monkeypatch.setattr(expand, "PTR", lambda ip: asked.append(ip) or "www.example.test")
    r = expand.find_reverse(["www.example.test"], D)
    assert asked == ["93.184.216.34"]      # 10.0.0.5's PTR is never asked
    assert r["found"] == {}               # its own name: already found


def test_reverse_dns_is_one_round(monkeypatch):
    # the new name's own address is never reverse-looked-up
    asked = []
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34"],
                                                "mail.example.test": ["93.184.216.34", "93.184.216.36"]}))
    monkeypatch.setattr(expand, "PTR", lambda ip: asked.append(ip) or "mail.example.test")
    expand.find_reverse(["www.example.test"], D)
    assert asked == ["93.184.216.34"]


def test_reverse_dns_is_capped_and_the_cut_is_said(monkeypatch):
    monkeypatch.setattr(expand, "MAX_PTR_IPS", 1)
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34", "93.184.216.35"]}))
    monkeypatch.setattr(expand, "PTR", lambda ip: None)
    r = expand.find_reverse(["www.example.test"], D)
    assert r["checked"] == 1
    assert r["notes"] == ["reverse DNS of 1 more addresses not looked up (over the 1 limit)"]


# ---------- in a scan ----------

def scan(monkeypatch, tmp_path, argv, found=("a.b.example.test",)):
    """A whole CLI scan with fake sources and enrichment. Returns the saved JSON."""
    def collect_ct(results, domain):
        results["sources"]["certspotter"] = {"source": "certspotter", "subdomains": list(found)}
    monkeypatch.setattr(cli, "collect_ct", collect_ct)
    monkeypatch.setattr(cli, "show_changes", lambda results: None)
    monkeypatch.setattr(cli.enrich, "enrich", lambda hosts: {
        "hosts": {h: {"ips": ["93.184.216.34"], "provider": "Example", "country": "US"} for h in hosts},
        "asn_error": None, "resolved": len(hosts), "unique_ips": 1, "providers": {"Example": len(hosts)},
        "private_ip_hosts": []})
    saved = {}
    monkeypatch.setattr(cli, "save_json", lambda results, path: saved.update(results))
    monkeypatch.setattr(cli.sys, "argv", ["monomi.py", D, "--json", str(tmp_path / "x.json"), *argv])
    assert cli.main() == 0
    return saved


@pytest.fixture
def lab_dns(monkeypatch):
    monkeypatch.setattr(expand, "RESOLVE", dns({"a.b.example.test": ["93.184.216.34"],
                                                "b.example.test": ["93.184.216.35"],
                                                "mail.example.test": ["93.184.216.34"]}))
    monkeypatch.setattr(expand, "PTR", {"93.184.216.34": "mail.example.test"}.get)


def test_enrich_adds_both_as_their_own_sources(monkeypatch, tmp_path, capsys, lab_dns):
    saved = scan(monkeypatch, tmp_path, ["--enrich"])
    assert saved["subdomains"] == ["a.b.example.test", "b.example.test", "mail.example.test"]
    assert saved["sources"]["parent name"]["subdomains"] == ["b.example.test"]
    assert saved["sources"]["reverse DNS"]["subdomains"] == ["mail.example.test"]
    assert "a parent name of a.b.example.test" in saved["sources"]["parent name"]["found_via"]["b.example.test"]
    out = capsys.readouterr().out
    assert "parent name: 1 new hostname (2 names between found hosts and the target checked)" in out
    assert "reverse DNS: 1 new hostname (1 addresses checked)" in out


def test_no_expand_turns_it_off(monkeypatch, tmp_path, lab_dns):
    saved = scan(monkeypatch, tmp_path, ["--enrich", "--no-expand"])
    assert saved["subdomains"] == ["a.b.example.test"]
    assert "parent name" not in saved["sources"] and "reverse DNS" not in saved["sources"]


def test_without_enrich_nothing_is_looked_up(monkeypatch, tmp_path, lab_dns):
    resolve = dns({})
    monkeypatch.setattr(expand, "RESOLVE", resolve)
    saved = scan(monkeypatch, tmp_path, [])
    assert saved["subdomains"] == ["a.b.example.test"] and resolve.asked == []


def test_a_failed_step_is_named_and_the_scan_goes_on(monkeypatch, tmp_path, capsys, lab_dns):
    def broken(hosts, domain, deadline=None):
        raise OSError("resolver gone")
    monkeypatch.setattr(expand, "find_reverse", broken)
    saved = scan(monkeypatch, tmp_path, ["--enrich"])
    assert saved["errors"]["reverse DNS"] == "OSError: resolver gone"
    assert saved["sources"]["parent name"]["subdomains"] == ["b.example.test"]
    assert "reverse DNS: failed (resolver gone)" in capsys.readouterr().out


def test_extra_hosts_are_never_expanded(monkeypatch, tmp_path):
    asked = []
    monkeypatch.setattr(expand, "RESOLVE", lambda names: asked.extend(names) or
                        {n: {"ips": [], "canonical": None} for n in names})
    extra = tmp_path / "extra.txt"
    extra.write_text("x.y.other.test\n")
    scan(monkeypatch, tmp_path, ["--enrich", "--extra-hosts", str(extra)])
    assert not any(n.endswith("other.test") for n in asked)


def test_found_hosts_stay_out_of_change_history():
    results = {"sources": {"certspotter": {"source": "certspotter", "subdomains": ["www.example.test"]},
                           "reverse DNS": {"source": "reverse DNS", "subdomains": ["mail.example.test"]}},
               "errors": {}}
    fresh, partial, notes = cli.history_input(results)
    assert "mail.example.test" not in {h for hosts in fresh.values() for h in hosts}


def test_evidence_says_how_a_host_was_found():
    results = {"target": D, "subdomains": ["mail.example.test"],
               "sources": {"reverse DNS": {"source": "reverse DNS", "subdomains": ["mail.example.test"],
                                           "collected_at": "2026-11-29T00:00:00+00:00",
                                           "found_via": {"mail.example.test": "the reverse DNS name of 93.184.216.34 "
                                                         "(an address of www.example.test), and it resolves back "
                                                         "to 93.184.216.34"}}}}
    facts = [e["fact"] for e in evidence.build_evidence(results)]
    assert ("mail.example.test was found by reverse DNS (the reverse DNS name of 93.184.216.34 "
            "(an address of www.example.test), and it resolves back to 93.184.216.34)") in facts


# ---------- over MCP: find_subdomains(expand=...) (v1.31.1) ----------

def mcp_ct(monkeypatch, hosts=("a.b.example.test",)):
    from monomi import mcp_server

    def fake_collect(results, domain, **kwargs):
        results["sources"] = {"certspotter": {"source": "certspotter", "subdomains": list(hosts),
                                              "subdomain_count": len(hosts),
                                              "collected_at": "2026-01-01T00:00:00Z"}}
        results["errors"] = {}
    monkeypatch.setattr(mcp_server, "collect_ct", fake_collect)
    return mcp_server


def test_mcp_expand_is_off_by_default_and_says_it_exists(monkeypatch, lab_dns):
    resolve = dns({})
    monkeypatch.setattr(expand, "RESOLVE", resolve)
    mcp_server = mcp_ct(monkeypatch)
    r = mcp_server.find_subdomains(D)
    assert resolve.asked == []                       # passive: not one DNS lookup
    assert r["hostname_count"] == 1 and "expand" not in r
    assert "expand=true" in r["expand_hint"]


def test_mcp_expand_adds_both_sources_counts_and_how(monkeypatch, lab_dns):
    mcp_server = mcp_ct(monkeypatch)
    r = mcp_server.find_subdomains(D, detail="full", expand=True)
    assert r["hostnames"] == ["a.b.example.test", "b.example.test", "mail.example.test"]
    assert r["sources"]["parent name"]["found"] == 1 and r["sources"]["reverse DNS"]["found"] == 1
    assert r["expand"]["parent name"] == {"found": 1, "checked": 2, "unconfirmed": 0, "notes": []}
    assert r["expand"]["reverse DNS"]["checked"] == 1
    assert r["found_via"]["mail.example.test"].startswith("the reverse DNS name of 93.184.216.34")
    assert "expand_hint" not in r


def test_mcp_expand_summary_keeps_the_counts_not_found_via(monkeypatch, lab_dns):
    mcp_server = mcp_ct(monkeypatch)
    r = mcp_server.find_subdomains(D, expand=True)
    assert r["detail"] == "summary" and r["hostname_count"] == 3
    assert r["expand"]["parent name"]["found"] == 1
    assert "found_via" not in r     # it's in the full_results_file


def test_mcp_expand_never_prints_to_stdout(monkeypatch, capsys, lab_dns):
    # stdout carries the MCP protocol: the CLI's progress lines must go to stderr
    mcp_server = mcp_ct(monkeypatch)
    mcp_server.find_subdomains(D, expand=True)
    out = capsys.readouterr()
    assert out.out == "" and "parent name: 1 new hostname" in out.err


def test_mcp_expand_step_failure_is_reported(monkeypatch, lab_dns):
    def broken(hosts, domain, deadline=None):
        raise OSError("resolver gone")
    monkeypatch.setattr(expand, "find_reverse", broken)
    mcp_server = mcp_ct(monkeypatch)
    r = mcp_server.find_subdomains(D, expand=True)
    assert r["expand"]["reverse DNS"] == {"error": "OSError: resolver gone"}
    assert r["errors"]["reverse DNS"] == "OSError: resolver gone"
    assert r["expand"]["parent name"]["found"] == 1


# ---------- the deadline (MCP's 60-second limit, v1.31.1) ----------

def test_a_passed_deadline_looks_nothing_up_and_says_so(monkeypatch):
    resolve = dns({"b.example.test": ["203.0.113.5"]})
    monkeypatch.setattr(expand, "RESOLVE", resolve)
    r = expand.find_parents(["a.b.example.test", "example.test"], D, deadline=0)
    assert resolve.asked == [] and r["found"] == {} and r["checked"] == 0
    assert r["notes"] == ["1 parent names not looked up: MCP time limit (the CLI looks up all)"]


def test_the_deadline_stops_between_batches(monkeypatch):
    monkeypatch.setattr(expand, "BATCH", 2)
    clock = iter([0, 0, 99, 99])           # two batch checks pass, then time is up
    monkeypatch.setattr(expand.time, "monotonic", lambda: next(clock))
    resolve = dns({})
    monkeypatch.setattr(expand, "RESOLVE", resolve)
    hosts = [f"x.p{i}.example.test" for i in range(5)] + ["example.test"]
    r = expand.find_parents(hosts, D, deadline=10)
    assert [len(b) for b in resolve.asked] == [2, 2] and r["checked"] == 4
    assert r["notes"] == ["1 parent names not looked up: MCP time limit (the CLI looks up all)"]


def test_reverse_dns_cut_by_the_deadline_is_left_out_not_unconfirmed(monkeypatch):
    # the PTR came back, but time ran out before the forward check: not counted either way
    calls = iter([0, 0, 0, 99])   # hosts' addresses, SPF, PTR, then the forward check is late
    monkeypatch.setattr(expand.time, "monotonic", lambda: next(calls, 99))
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34"],
                                                "mail.example.test": ["93.184.216.34"]}))
    monkeypatch.setattr(expand, "PTR", lambda ip: "mail.example.test")
    r = expand.find_reverse(["www.example.test"], D, deadline=10)
    assert r["found"] == {} and r["unconfirmed"] == 0
    assert r["notes"] == ["1 reverse DNS names (to confirm) not looked up: MCP time limit (the CLI looks up all)"]


def test_the_cli_passes_no_deadline(monkeypatch, tmp_path):
    seen = []
    monkeypatch.setattr(expand, "find_parents", lambda h, d, deadline=None: seen.append(deadline) or
                        {"found": {}, "checked": 0, "notes": []})
    monkeypatch.setattr(expand, "find_reverse", lambda h, d, deadline=None: seen.append(deadline) or
                        {"found": {}, "checked": 0, "unconfirmed": 0, "notes": []})
    scan(monkeypatch, tmp_path, ["--enrich"])
    assert seen == [None, None]


def test_mcp_passes_a_deadline_under_the_app_limit(monkeypatch):
    seen = []
    monkeypatch.setattr(expand, "find_parents", lambda h, d, deadline=None: seen.append(deadline) or
                        {"found": {}, "checked": 0, "notes": []})
    monkeypatch.setattr(expand, "find_reverse", lambda h, d, deadline=None: seen.append(deadline) or
                        {"found": {}, "checked": 0, "unconfirmed": 0, "notes": []})
    mcp_server = mcp_ct(monkeypatch)
    before = expand.time.monotonic()
    mcp_server.find_subdomains(D, expand=True)
    assert len(seen) == 2 and seen[0] == seen[1]
    assert before + 50 < seen[0] <= expand.time.monotonic() + mcp_server.EXPAND_BY


# ---------- SPF addresses feed reverse DNS (v1.32, issue #35) ----------

def test_spf_addresses_are_single_ipv4s_only(monkeypatch):
    monkeypatch.setattr(expand, "SPF_TXT", lambda name: [
        "google-site-verification=abc",
        "v=spf1 ip4:93.184.216.40 +ip4:93.184.216.41/32 ip4:93.184.216.0/24 ip6:2001:db8::1 "
        "include:sendgrid.net ~ip4:93.184.216.40 ip4:junk -all"])
    assert expand.spf_addresses(D) == ["93.184.216.40", "93.184.216.41"]


def test_spf_with_two_records_is_left_alone(monkeypatch):
    monkeypatch.setattr(expand, "SPF_TXT", lambda name: ["v=spf1 ip4:93.184.216.40 -all",
                                                         "v=spf1 ip4:93.184.216.41 -all"])
    assert expand.spf_addresses(D) == []


def test_reverse_dns_of_an_spf_address_says_where_it_came_from(monkeypatch):
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34"],
                                                "mx1.example.test": ["93.184.216.40"]}))
    monkeypatch.setattr(expand, "SPF_TXT", lambda name: ["v=spf1 ip4:93.184.216.40 ip4:10.0.0.9 -all"])
    asked = []
    monkeypatch.setattr(expand, "PTR", lambda ip: asked.append(ip) or {"93.184.216.40": "mx1.example.test"}.get(ip))
    r = expand.find_reverse(["www.example.test"], D)
    assert sorted(asked) == ["93.184.216.34", "93.184.216.40"]       # the private SPF address is never asked
    assert r["found"] == {"mx1.example.test": "the reverse DNS name of 93.184.216.40 (listed in example.test's "
                                              "SPF record), and it resolves back to 93.184.216.40"}


def test_an_spf_address_also_used_by_a_host_is_named_by_the_host(monkeypatch):
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34"],
                                                "mail.example.test": ["93.184.216.34"]}))
    monkeypatch.setattr(expand, "SPF_TXT", lambda name: ["v=spf1 ip4:93.184.216.34 -all"])
    monkeypatch.setattr(expand, "PTR", lambda ip: "mail.example.test")
    r = expand.find_reverse(["www.example.test"], D)
    assert "(an address of www.example.test)" in r["found"]["mail.example.test"]
    assert r["checked"] == 1                                         # one address, asked once


def test_an_unreadable_spf_record_is_a_note_not_a_failure(monkeypatch):
    from monomi.dnscheck import DNSLookupError

    def broken(name):
        raise DNSLookupError("no DNS server answered")
    monkeypatch.setattr(expand, "SPF_TXT", broken)
    monkeypatch.setattr(expand, "RESOLVE", dns({"www.example.test": ["93.184.216.34"]}))
    monkeypatch.setattr(expand, "PTR", lambda ip: None)
    r = expand.find_reverse(["www.example.test"], D)
    assert r["checked"] == 1
    assert r["notes"] == ["example.test's SPF record couldn't be read (DNSLookupError): its addresses were skipped"]
