"""Tests for suggest.py: which check to run next, from what a scan found.

Hostnames without dots on purpose (the chat app turns dotted names into links).
"""

from monomi import suggest


def scan(**extra):
    """Discovery only: three hostnames, nothing looked up yet."""
    return {"target": "lab", "subdomains": ["lab", "staging", "www"], **extra}


def enriched(**extra):
    """lab + staging on the target's own server, www behind a CDN, old a dangling CNAME."""
    hosts = {
        "lab": {"ips": ["198.51.100.7"], "canonical": None, "dns": "live", "provider": "DigitalOcean"},
        "staging": {"ips": ["198.51.100.7"], "canonical": None, "dns": "live", "provider": "DigitalOcean"},
        "www": {"ips": ["203.0.113.9"], "canonical": None, "dns": "live", "provider": "Cloudflare"},
        "old": {"ips": [], "canonical": None, "dns": "dangling_cname", "provider": None},
    }
    return scan(enrichment={"hosts": hosts}, **extra)


def flags(results, **kw):
    return [c["flag"] for c in suggest.next_checks(results, **kw)]


def test_discovery_only_suggests_looking_the_hosts_up():
    checks = suggest.next_checks(scan())
    assert [c["flag"] for c in checks] == ["--enrich", "--email"]
    assert checks[0]["why"].startswith("3 hostnames were found but not looked up")
    assert checks[0]["mcp_tool"] == "enrich_hosts" and checks[1]["mcp_tool"] == "check_email_auth"


def test_enriched_scan_suggests_from_what_it_found():
    checks = {c["flag"]: c for c in suggest.next_checks(enriched())}
    assert list(checks) == ["--ports", "--takeover", "--fingerprint", "--email"]
    # One own IP (the CDN edge isn't the target's server), one CNAME, two hosts on own servers
    assert checks["--ports"]["why"].startswith("1 IP is a server of the target's own")
    assert checks["--takeover"]["why"].startswith("1 hostname is a CNAME")
    assert checks["--fingerprint"]["why"].startswith("2 hosts sit on the target's own servers")


def test_only_fingerprint_is_marked_active():
    active = [c["flag"] for c in suggest.next_checks(enriched()) if c["active"]]
    assert active == ["--fingerprint"]


def test_a_check_that_ran_is_never_suggested_again():
    done = enriched(exposure={"ips": {}}, takeover={}, fingerprint={"hosts": {}}, email={})
    assert suggest.next_checks(done) == []


def test_no_ports_or_fingerprint_when_everything_is_behind_a_cdn():
    results = enriched()
    for h in ("lab", "staging"):
        results["enrichment"]["hosts"][h] = {"ips": ["203.0.113.9"], "dns": "live", "provider": "Cloudflare"}
    assert flags(results) == ["--takeover", "--email"]


def test_private_ips_are_not_the_targets_public_servers():
    results = enriched()
    for h in ("lab", "staging"):
        results["enrichment"]["hosts"][h] = {"ips": ["10.0.0.5"], "private_ips": ["10.0.0.5"], "dns": "live"}
    assert "--ports" not in flags(results) and "--fingerprint" not in flags(results)


def test_no_takeover_suggestion_without_a_cname():
    results = enriched()
    results["enrichment"]["hosts"].pop("old")
    assert "--takeover" not in flags(results)
    results["enrichment"]["hosts"]["www"]["canonical"] = "site.cdn"  # a live CNAME counts too
    assert "--takeover" in flags(results)


def test_cves_found_suggests_saving_them_once():
    exposure = {"ips": {
        "198.51.100.7": {"shared_edge": False, "vulns": ["CVE-2099-0001", "CVE-2099-0002"]},
        "203.0.113.9": {"shared_edge": True, "vulns": ["CVE-2099-0003"]},  # the CDN's, not the target's
    }}
    results = enriched(exposure=exposure, takeover={}, fingerprint={"hosts": {}}, email={})
    (check,) = suggest.next_checks(results)
    assert check["flag"] == "--cves FILE" and check["why"].startswith("2 known CVEs were found")
    assert suggest.next_checks(results, cves_saved=True) == []


def test_terminal_lists_suggestions_and_saves_them(capsys):
    from monomi.cli import show_next_checks
    results = enriched()
    show_next_checks(results)
    text = capsys.readouterr().out
    assert "Next checks worth running (suggestions only" in text
    assert "--ports        1 IP is a server" in text
    assert "--fingerprint  ACTIVE, sends requests to the target: 2 hosts sit" in text
    assert [c["flag"] for c in results["next_checks"]] == ["--ports", "--takeover", "--fingerprint", "--email"]


def test_terminal_says_nothing_when_there_is_nothing_to_add(capsys):
    from monomi.cli import show_next_checks
    results = enriched(exposure={"ips": {}}, takeover={}, fingerprint={"hosts": {}}, email={})
    show_next_checks(results)
    assert capsys.readouterr().out == ""
    assert results["next_checks"] == []


def test_third_party_hosting_is_not_one_of_the_targets_own_servers():
    """v1.13.1: a store on Shopify or a forum on Discourse runs on the vendor's
    servers, so it doesn't count toward "hosts on the target's own servers"."""
    results = enriched()
    results["enrichment"]["hosts"]["shop"] = {"ips": ["192.0.2.77"], "canonical": None,
                                              "dns": "live", "provider": "Shopify"}
    assert set(suggest._own_ips(results)) == {"198.51.100.7"}


# --- v1.30.1 (issue #29): only a 2xx page is a real page ----------------------------

def fingerprinted(statuses):
    """enriched() plus a --fingerprint run: one host per status."""
    hosts = {f"h{i}": {"status": s, "techs": [], "header_issues": []} for i, s in enumerate(statuses)}
    return enriched(fingerprint={"hosts": hosts})


FIELD_TEST = [200, 200, 200, 403, 403, 403, 403, 503, 503, 404]   # 10 hosts, 3 real pages


def by_flag(results):
    return {c["flag"]: c for c in suggest.next_checks(results)}


def test_only_hosts_with_a_2xx_page_count_as_real_pages():
    checks = by_flag(fingerprinted(FIELD_TEST))
    for flag in ("--exposed-files", "--content"):
        assert checks[flag]["why"].startswith("3 hosts served a real page (HTTP 2xx)")
        assert checks[flag]["hosts"] == ["h0", "h1", "h2"]   # named, so the next check targets them


def test_no_real_page_means_no_exposed_files_or_content_suggestion():
    checks = by_flag(fingerprinted([403, 404, 503, 500]))
    assert "--exposed-files" not in checks and "--content" not in checks


def test_probe_counts_the_final_page_after_redirects():
    results = enriched(probe={"hosts": {"moved": {"status": 200, "chain": [{"status": 301}]},
                                        "blocked": {"status": 302, "redirect_blocked": "elsewhere"},
                                        "down": {"status": 503}}})
    assert by_flag(results)["--exposed-files"]["hosts"] == ["moved"]


def test_without_the_2xx_rule_every_answer_counted(monkeypatch):
    # The removal test: the field test's "10 hosts served a real page"
    monkeypatch.setattr(suggest, "real_page_hosts",
                        lambda r: sorted((r.get("fingerprint") or {}).get("hosts") or {}))
    assert by_flag(fingerprinted(FIELD_TEST))["--exposed-files"]["why"].startswith("10 hosts served")


# --- v1.30.2: never an active check out of scope ---

def test_active_suggestions_leave_out_of_scope_hosts_out():
    results = fingerprinted([200, 200, 200])
    results["paths"] = {"out_of_scope_hosts": ["h1", "staging"]}
    checks = by_flag(results)
    assert checks["--exposed-files"]["hosts"] == ["h0", "h2"]
    assert checks["--exposed-files"]["why"].startswith(
        "2 hosts served a real page (HTTP 2xx) (1 out of scope left out)")
    results = enriched(paths={"out_of_scope_hosts": ["staging"]})
    assert by_flag(results)["--fingerprint"]["why"].startswith(
        "1 host sits on the target's own servers (1 out of scope left out)")


def test_only_out_of_scope_hosts_means_no_active_suggestion():
    results = enriched(paths={"out_of_scope_hosts": ["lab", "staging"]})
    assert "--fingerprint" not in by_flag(results)
    assert "--ports" in by_flag(results)   # passive: Shodan's records, nothing sent to the target


def test_without_the_scope_filter_out_of_scope_hosts_were_suggested(monkeypatch):
    # The removal test
    monkeypatch.setattr(suggest, "out_of_scope", lambda results: set())
    results = enriched(paths={"out_of_scope_hosts": ["lab", "staging"]})
    assert by_flag(results)["--fingerprint"]["why"].startswith("2 hosts sit on the target's own servers")
