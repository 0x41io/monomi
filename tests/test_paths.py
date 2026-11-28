# Hostnames without dots on purpose: the chat app turns dotted names into
# Markdown links when code is copied. The path rules don't care.
import pytest

from monomi.evidence import build_evidence
from monomi.paths import _name_match, build_paths, fix_first_parts


def lab_results():
    """Like the 41xlab lab: apex + staging on one server, www behind a CDN."""
    hosts = ["lab", "staging", "www"]
    return {
        "target": "lab",
        "subdomains": hosts,
        "sources": {"certlog": {"source": "certlog", "subdomains": hosts}},
        "enrichment": {
            "hosts": {
                "lab": {"ips": ["198.51.100.7"], "provider": "DigitalOcean"},
                "staging": {"ips": ["198.51.100.7"], "provider": "DigitalOcean"},
                "www": {"ips": ["203.0.113.9"], "provider": "Cloudflare"},
            },
            "private_ip_hosts": [],
        },
        "fingerprint": {
            "hosts": {
                h: {"collected_at": None, "status": 200, "header_issues": [],
                    "techs": [{"tech": "nginx", "version": "1.28.3", "evidence": "Server header"}]}
                for h in ["lab", "staging"]
            },
        },
        "email": {
            "collected_at": None,
            "spf": {"record": None, "issues": []},
            "dmarc": {"record": None, "issues": []},
            "dkim": {"selectors": [], "issues": []},
            "verdict": {"verdict": "spoofable", "summary": "no DMARC", "notes": []},
        },
        "takeover": {"leads": [], "stale": [], "checked": 3, "errors": [], "collected_at": None},
    }


def run(results):
    ev = build_evidence(results)
    return build_paths(results, ev), ev


def with_cves(results, ip="198.51.100.7"):
    """Shodan lists a known CVE on the server: what turns a side door lead into a path."""
    results["exposure"] = {"ips": {ip: {"shared_edge": False, "hosts": ["lab"], "ports": [80, 443],
                                        "tags": [], "risky": [], "vulns": ["CVE-2099-0001"]}}}
    return results


def test_lab_gives_email_and_side_door_paths():
    out, ev = run(lab_results())
    titles = [p["title"] for p in out["paths"]]
    # A risky name on the production server, with no way in shown, is a lead (L1), not a path
    assert titles == ["Send email as lab"]
    assert [p["title"] for p in out["leads"]] == [
        "Check whether staging is a side door into 198.51.100.7",
        "Check whether www can be reached around Cloudflare through 198.51.100.7"]
    assert [p["id"] for p in out["paths"] + out["leads"]] == ["P1", "L1", "L2"]
    side = out["leads"][0]
    assert side["severity"] == "Medium"
    assert side["strength"] == "Lead"  # the version step needs checking
    assert [s["label"] for s in side["steps"]] == ["Observed", "Observed", "Inference", "Lead"]
    # The lab scan never asked Shodan, and the lead says so instead of "none found"
    assert side["missing"] == ("nothing shows a way into this host yet (open services and known CVEs "
                               "on 198.51.100.7 weren't looked up: --ports wasn't run)")
    # No separate "known flaws" path for an IP the side door already covers
    assert not any(t.startswith("Exploit") for t in titles)


def test_every_step_cites_real_evidence():
    out, ev = run(lab_results())
    known = {e["id"] for e in ev}
    assert out["leads"]
    for p in out["paths"] + out["leads"]:
        for s in p["steps"]:
            assert s["evidence"], (p["title"], s["text"])
            assert set(s["evidence"]) <= known


def test_clean_target_has_no_paths():
    results = lab_results()
    results["subdomains"] = ["lab"]
    results["enrichment"]["hosts"] = {"lab": {"ips": ["198.51.100.7"], "provider": "DigitalOcean"}}
    results["fingerprint"]["hosts"] = {}
    results["email"]["verdict"]["verdict"] = "protected"
    out, _ = run(results)
    assert out == {"paths": [], "leads": [], "set_aside": [], "fix_first": None,
                   "more": 0, "more_leads": 0, "more_leads_hosts": [], "more_set_aside": 0,
                   "out_of_scope_hosts": []}


def test_cdn_ip_is_never_a_side_door():
    results = lab_results()
    results["enrichment"]["hosts"]["staging"] = {"ips": ["203.0.113.9"], "provider": "Cloudflare"}
    out, _ = run(results)
    assert side_doors(out) == []


def test_takeover_path_chains_into_spoofed_email():
    results = lab_results()
    results["subdomains"].append("oldapp")  # a takeover check only runs on the scan's own hosts
    results["takeover"]["leads"] = [{"host": "oldapp", "cname": "gone-app", "service": "Azure App Service",
                                     "claimable": True, "nxdomain_confirmed_by": ["Cloudflare"],
                                     "collected_at": None}]
    out, ev = run(results)
    # Both are High; the email path is surer (no Lead step), so it comes first
    assert [p["title"] for p in out["paths"][:2]] == ["Send email as lab", "Take over oldapp"]
    takeover = out["paths"][1]
    assert takeover["strength"] == "Lead"
    assert "linking to oldapp" in takeover["steps"][-1]["text"]
    # Each fix closes one path here, so the tie goes to the first path
    assert out["fix_first"]["closes"] == ["P1"]


def test_exposed_service_ranks_right_after_email():
    results = lab_results()
    results["subdomains"].append("db")
    results["exposure"] = {"ips": {"198.51.100.20": {"shared_edge": False, "hosts": ["db"], "ports": [5432],
                                                     "tags": [], "risky": ["5432/PostgreSQL"], "vulns": []}}}
    out, ev = run(results)
    titles = [p["title"] for p in out["paths"]]
    assert titles[:2] == ["Send email as lab", "Attack the exposed services on 198.51.100.20"]


def test_one_side_door_per_server_names_every_host_and_has_an_owner():
    # staging and dev both sit on the production server: one path that names both
    results = lab_results()
    results["subdomains"].append("dev")
    results["enrichment"]["hosts"]["dev"] = {"ips": ["198.51.100.7"], "provider": "DigitalOcean"}
    results["email"]["verdict"]["verdict"] = "protected"
    out, ev = run(with_cves(results))
    # Only one side door per IP, so the leaks stay in one path: closes P1
    assert [p["title"] for p in out["paths"]] == ["Use dev and staging as a side door into 198.51.100.7"]
    side = out["paths"][0]
    assert side["steps"][0]["text"].startswith("dev and staging are live")
    assert len(side["steps"][0]["evidence"]) == 2  # both risky-name facts
    # Two risky hosts = two actions, plus the upgrade: the CVE is on the server itself
    assert [a["evidence"] for a in side["actions"][:2]] == [[e] for e in side["steps"][0]["evidence"]]
    assert side["actions"][2]["evidence"] == side["steps"][-1]["evidence"]
    fix = out["fix_first"]
    assert fix["actions"] == side["actions"]
    assert fix["closes"] == ["P1"]
    assert fix["actions"][0]["owners"] == ["server / infrastructure admin"]
    # The fix says what to do, not why the name matched a rule
    assert [a["what"] for a in fix["actions"]] == [
        "Take dev off the internet or restrict who can reach it",
        "Take staging off the internet or restrict who can reach it",
        "Upgrade or patch the server software on 198.51.100.7"]


def test_paths_are_capped():
    results = lab_results()
    results["subdomains"].extend(f"app{i}" for i in range(12))
    results["takeover"]["leads"] = [{"host": f"app{i}", "cname": f"gone{i}", "service": "Azure App Service",
                                     "claimable": True, "nxdomain_confirmed_by": ["Cloudflare"],
                                     "collected_at": None} for i in range(12)]
    out, _ = run(results)
    assert len(out["paths"]) == 10
    assert out["more"] == 3  # 12 takeovers + email = 13 (the side door is a lead)
    assert len(out["leads"]) == 2 and out["more_leads"] == 0


def test_check_paths_finds_left_out_and_made_up_paths():
    from monomi.paths import check_paths
    out, _ = run(lab_results())  # P1 and leads L1, L2
    assert check_paths("### P1: email\n### L1: side door\n### L2: CDN", out) == ([], [])
    assert check_paths("### P1: email only", out) == (["L1", "L2"], [])
    assert check_paths("### P1 ### L1 ### L2 ### P2 ### L3", out) == ([], ["P2", "L3"])
    # Words like HTTP2, SP1 or TLS1 aren't path or lead IDs
    assert check_paths("P1 L1 L2 over HTTP2, SP1, TLS1", out) == ([], [])


def test_appendix_lists_paths_and_fix_first():
    from monomi.paths import paths_appendix
    out, _ = run(lab_results())
    text = paths_appendix(out)
    assert "**P1: Send email as lab** (High, weakest step: Inference, gate 6/6)" in text
    assert "4. Lead: The server shows software versions" in text
    assert "**Fix this first**" in text and "owner: DNS admin, email admin" in text


def test_appendix_says_when_no_path_was_found():
    from monomi.paths import paths_appendix
    text = paths_appendix({"paths": [], "fix_first": None, "more": 0})
    assert "No attack path found" in text
    assert "Fix this first" not in text


def test_terminal_shows_paths_without_ai(capsys):
    from monomi.cli import show_paths
    results = lab_results()
    out, ev = run(results)
    results["paths"] = out
    show_paths(results)
    text = capsys.readouterr().out
    assert "P1  HIGH  Send email as lab" in text
    assert "4. Lead: The server shows software versions" in text
    assert "Fix this first (DNS admin, email admin)" in text


def test_terminal_says_no_path_only_when_a_check_ran(capsys):
    from monomi.cli import show_paths
    empty = {"paths": [], "fix_first": None, "more": 0}
    show_paths({"paths": empty})  # discovery only: nothing to chain, say nothing
    assert capsys.readouterr().out == ""
    show_paths({"paths": empty, "email": {}})
    assert "No attack path found" in capsys.readouterr().out


def test_names_reads_like_a_sentence():
    from monomi.paths import _names
    assert _names(["a"]) == "a"
    assert _names(["a", "b"]) == "a and b"
    assert _names(["a", "b", "c"]) == "a, b and c"
    assert _names(["a", "b", "c", "d", "e"]) == "a, b, c and 2 more"


def test_dangling_cname_under_cloud_provider_builds_no_path():
    results = lab_results()
    results["takeover"]["leads"] = [{"host": "oldapi", "cname": "gone-api.svc.us-east-1.amazonaws.com",
                                     "service": None, "claimable": False, "collected_at": None}]
    out, ev = run(results)
    fact = next(e for e in ev if e["host"] == "oldapi")
    assert fact["kind"] == "dangling_provider"
    assert "can-i-take-over-xyz" in fact["fact"]
    assert not any("oldapi" in p["title"] for p in out["paths"])


def other_leads(out):
    """Leads except "go around the CDN", which the lab always has (www is behind one)."""
    return [p for p in out["leads"] if "reached around" not in p["title"]]


def side_doors(out):
    """Side doors of either kind: attack paths and leads."""
    return [p for p in out["paths"] + out["leads"] if "side door" in p["title"]]


def test_private_ip_is_never_a_side_door():
    # Internal addresses in public DNS can't be reached from the internet
    results = lab_results()
    for h in ("lab", "staging"):
        results["enrichment"]["hosts"][h] = {"ips": ["10.1.2.3"], "private_ips": ["10.1.2.3"],
                                             "provider": "PRIVATE IP"}
    out, ev = run(results)
    assert side_doors(out) == []


def test_host_on_several_ips_is_a_load_balancer():
    # Several IPs (one per cloud zone) = a load balancer, not one server: no side door
    results = lab_results()
    three = ["198.51.100.7", "198.51.100.8", "198.51.100.9"]
    for h in ("lab", "staging"):
        results["enrichment"]["hosts"][h]["ips"] = three
    out, ev = run(results)
    assert side_doors(out) == []


def test_many_hosts_on_one_ip_is_a_shared_front_door():
    # 11 more hosts on the same IP = shared load balancer, not one server
    results = lab_results()
    for i in range(11):
        results["subdomains"].append(f"app{i}")
        results["enrichment"]["hosts"][f"app{i}"] = {"ips": ["198.51.100.7"], "provider": "DigitalOcean"}
    out, ev = run(results)
    assert side_doors(out) == []


def test_side_door_wording_follows_the_category():
    # An admin host is a way in through its login page, not "non-production"
    results = lab_results()
    results["subdomains"] = ["lab", "admin", "www"]
    results["sources"]["certlog"]["subdomains"] = results["subdomains"]
    hosts = results["enrichment"]["hosts"]
    hosts["admin"] = hosts.pop("staging")
    out, ev = run(results)
    door = side_doors(out)[0]
    assert door["steps"][0]["text"] == "admin is live and named like a login or remote-access host"
    assert door["steps"][2]["text"].startswith("Login and remote-access pages are where attackers try")


def test_side_door_wording_for_a_management_console():
    results = lab_results()
    results["subdomains"] = ["lab", "mdm", "www"]
    results["sources"]["certlog"]["subdomains"] = results["subdomains"]
    hosts = results["enrichment"]["hosts"]
    hosts["mdm"] = hosts.pop("staging")
    out, ev = run(results)
    door = side_doors(out)[0]
    assert door["steps"][0]["text"] == "mdm is live and named like a device or infrastructure console"
    assert door["steps"][2]["text"].startswith("Management consoles control many machines")


def test_vercel_ip_is_never_a_side_door():
    # The Yuga Labs case: Vercel's IP labeled AWS, and no --ports run to
    # mark it shared_edge. Two hosts on it are two Vercel sites, not one server.
    results = lab_results()
    for h in ("lab", "staging"):
        results["enrichment"]["hosts"][h] = {"ips": ["216.150.1.1"], "provider": "AWS"}
    out, ev = run(results)
    assert side_doors(out) == []


# ---------- fix groups (v1.10) ----------

def three_side_doors():
    """Three test hosts on the production server, email protected: one path."""
    results = lab_results()
    for h in ("dev", "uat"):
        results["subdomains"].append(h)
        results["enrichment"]["hosts"][h] = {"ips": ["198.51.100.7"], "provider": "DigitalOcean"}
    results["email"]["verdict"]["verdict"] = "protected"
    return with_cves(results)  # a known CVE on the server makes it an attack path


def test_one_host_never_closes_a_three_host_side_door():
    # The bug from the field: "fix one host, closes P1" on a three-host path
    out, ev = run(three_side_doors())
    assert len(out["paths"]) == 1
    fix = out["fix_first"]
    assert len(fix["actions"]) == 4  # three hosts + the server upgrade
    assert [a["evidence"] for a in fix["actions"][:3]] == [[e] for e in out["paths"][0]["steps"][0]["evidence"]]
    assert fix["closes"] == ["P1"]  # all four together
    assert fix["partial"] == [] and fix["still_required_actions"] == []


def test_a_fix_that_closes_alone_beats_a_group():
    # Email (one action, closes P1) wins over the side door's three actions
    results = lab_results()
    results["subdomains"].append("dev")
    results["enrichment"]["hosts"]["dev"] = {"ips": ["198.51.100.7"], "provider": "DigitalOcean"}
    out, ev = run(with_cves(results))
    assert [len(p["actions"]) for p in out["paths"]] == [1, 3]
    fix = out["fix_first"]
    assert len(fix["actions"]) == 1 and fix["closes"] == ["P1"]


def test_known_flaws_are_one_upgrade_action():
    results = lab_results()
    results["enrichment"]["hosts"].pop("staging")  # no side door, so rule D builds the path
    results["subdomains"].remove("staging")
    results["email"]["verdict"]["verdict"] = "protected"
    out, ev = run(with_cves(results))
    (path,) = out["paths"]
    assert path["title"] == "Exploit known flaws on 198.51.100.7" and path["severity"] == "Medium"
    (action,) = path["actions"]
    assert action["what"] == "Upgrade or patch the server software on 198.51.100.7"
    assert action["evidence"] == path["steps"][0]["evidence"]
    assert other_leads(out) == []


def test_a_version_with_no_matched_cve_is_a_lead():
    results = lab_results()
    results["enrichment"]["hosts"].pop("staging")
    results["subdomains"].remove("staging")
    results["email"]["verdict"]["verdict"] = "protected"
    out, ev = run(results)
    assert out["paths"] == [] and out["fix_first"] is None
    (lead,) = other_leads(out)
    assert lead["id"] == "L2" and lead["severity"] == "Low"  # after the surer CDN lead
    assert lead["title"] == "Check whether the software on 198.51.100.7 has known flaws"
    assert lead["missing"] == ("known CVEs for 198.51.100.7 weren't looked up (--ports wasn't run), "
                               "so the versions are unverified")
    assert [s["label"] for s in lead["steps"]] == ["Observed", "Lead"]


def test_partial_is_recorded_when_an_action_is_in_two_paths():
    from monomi.paths import _fix_first
    a = {"what": "fix a", "evidence": ["E1"], "owners": ["DNS admin"]}
    b = {"what": "fix b", "evidence": ["E2"], "owners": ["app owner"]}
    built = [{"id": "P1", "actions": [a, b]}, {"id": "P2", "actions": [a]}]
    fix = _fix_first(built)
    assert fix["actions"] == [a] and fix["closes"] == ["P2"]
    assert fix["partial"] == [{"path": "P1", "of": 2}]
    assert fix["still_required_actions"] == [b]


def test_fix_first_wording_never_says_one_of_several_closes():
    from monomi.paths import fix_first_parts, paths_appendix
    out, ev = run(three_side_doors())
    t = fix_first_parts(out["fix_first"])
    assert t["label"] == "Fix these 4 first"
    assert t["closes"] == "together they close P1"
    assert len(t["ids"]) >= 4 and t["owners"] == "server / infrastructure admin"
    text = paths_appendix(out)
    assert "**Fix these 4 first**" in text and "together they close P1" in text
    assert "Fix this first" not in text


def test_terminal_shows_a_group_fix(capsys):
    from monomi.cli import show_paths
    results = three_side_doors()
    out, ev = run(results)
    results["paths"] = out
    show_paths(results)
    text = capsys.readouterr().out
    assert "Fix these 4 first (server / infrastructure admin): Take dev off the internet" in text
    assert "matched rule word" not in text.split("Fix these 4 first")[1]
    assert "-> together they close P1" in text


def test_old_saved_paths_get_actions():
    from monomi.paths import upgrade_saved
    out, ev = run(three_side_doors())
    path = out["paths"][0]
    leaks = path["steps"][-1]["evidence"]
    # What v1.9 saved: a flat "fix" list (names + leaks) and a one-fact fix_first
    names = path["steps"][0]["evidence"]
    old = {"paths": [dict(path, fix=names + leaks)],
           "fix_first": {"evidence": "E1", "fact": "x", "owners": [], "closes": ["P1"]}, "more": 0}
    del old["paths"][0]["actions"]
    new = upgrade_saved(old, ev)
    assert new["paths"][0]["actions"] == path["actions"]  # hosts + the upgrade (a CVE is matched)
    assert "fix" not in new["paths"][0]
    assert new["fix_first"] == out["fix_first"]
    assert upgrade_saved(out, ev) is out  # already new: left alone


# ---------- Lead tier (v1.10) ----------

def test_side_door_is_a_lead_until_something_shows_a_way_in():
    out, ev = run(lab_results())
    assert side_doors(out) == other_leads(out) and len(side_doors(out)) == 1
    # A lead is never part of "fix this first": only the email path is
    lead_ids = {e for a in out["leads"][0]["actions"] for e in a["evidence"]}
    fix_ids = {e for a in out["fix_first"]["actions"] for e in a["evidence"]}
    assert out["fix_first"]["closes"] == ["P1"] and not lead_ids & fix_ids


def test_known_cve_promotes_a_side_door_to_an_attack_path():
    out, ev = run(with_cves(lab_results()))
    assert other_leads(out) == []
    (door,) = side_doors(out)
    assert door["id"] == "P2" and door["title"] == "Use staging as a side door into 198.51.100.7"
    assert "missing" not in door
    cve = next(e["id"] for e in ev if e["kind"] == "cves")
    assert cve in door["steps"][-1]["evidence"]
    # The IP is covered by the side door, so no second "known flaws" path
    assert not any(p["title"].startswith("Exploit") for p in out["paths"])


def test_risky_service_promotes_a_side_door_and_is_cited():
    results = lab_results()
    results["exposure"] = {"ips": {"198.51.100.7": {"shared_edge": False, "hosts": ["lab"], "ports": [5432],
                                                    "tags": [], "risky": ["5432/PostgreSQL"], "vulns": []}}}
    out, ev = run(results)
    assert other_leads(out) == []
    (door,) = side_doors(out)
    risky = next(e["id"] for e in ev if e["kind"] == "risky_service")
    step = next(s for s in door["steps"] if "services open to the internet" in s["text"])
    assert step["evidence"] == [risky] and step["label"] == "Observed"


def test_web_ports_or_a_version_alone_never_promote():
    results = lab_results()  # the lab already shows an nginx version
    results["exposure"] = {"ips": {"198.51.100.7": {"shared_edge": False, "hosts": ["lab"], "ports": [80, 443],
                                                    "tags": [], "risky": [], "vulns": []}}}
    out, ev = run(results)
    assert len(other_leads(out)) == 1 and len(out["paths"]) == 1  # just the email path


def test_only_leads_means_no_attack_path(capsys):
    from monomi.cli import show_paths
    from monomi.paths import paths_appendix
    results = lab_results()
    results["email"]["verdict"]["verdict"] = "protected"
    out, ev = run(results)
    assert out["paths"] == [] and out["fix_first"] is None and len(out["leads"]) == 2
    results["paths"] = out
    show_paths(results)
    text = capsys.readouterr().out
    assert "No attack path found, 2 leads to investigate." in text
    assert "L1  LEAD  Check whether staging is a side door" in text
    assert "Missing: nothing shows a way into this host yet" in text
    assert "Fix this first" not in text
    md = paths_appendix(out)
    assert "*No attack path found in this scan's evidence.*" in md
    assert "**Leads to investigate**" in md and "- **L1: Check whether staging" in md
    assert "  - Missing: nothing shows a way into this host yet" in md


def test_leads_are_capped():
    results = lab_results()
    results["email"]["verdict"]["verdict"] = "protected"
    for i in range(12):  # 12 more servers, each with production + a test host
        ip = f"198.51.100.{100 + i}"
        for h in (f"shop{i}", f"dev{i}"):
            results["subdomains"].append(h)
            results["enrichment"]["hosts"][h] = {"ips": [ip], "provider": "DigitalOcean"}
    out, _ = run(results)
    assert len(out["leads"]) == 10 and out["more_leads"] == 4  # 13 side doors + the CDN lead
    assert [p["id"] for p in out["leads"]][:2] == ["L1", "L2"]


def test_old_saved_side_door_without_a_cve_drops_the_version_facts():
    from monomi.paths import upgrade_saved
    out, ev = run(lab_results())
    lead = out["leads"][0]  # v1.9 saved this as a path, with the leaks in "fix"
    names, leaks = lead["steps"][0]["evidence"], lead["steps"][-1]["evidence"]
    old_path = {k: v for k, v in lead.items() if k not in ("actions", "missing")}
    old = {"paths": [dict(old_path, id="P1", fix=names + leaks)], "fix_first": None, "more": 0}
    new = upgrade_saved(old, ev)
    assert [a["evidence"] for a in new["paths"][0]["actions"]] == [[e] for e in names]


# ---------- Go around the CDN (v1.10) ----------

def cdn_lead(out):
    return [p for p in out["leads"] if "reached around" in p["title"]]


def test_cdn_bypass_is_a_lead_that_names_what_is_missing():
    out, ev = run(lab_results())
    (lead,) = cdn_lead(out)
    assert lead["title"] == "Check whether www can be reached around Cloudflare through 198.51.100.7"
    assert lead["severity"] == "Low" and lead["strength"] == "Inference"
    assert [s["label"] for s in lead["steps"]] == ["Observed", "Observed", "Inference"]
    assert lead["steps"][0]["text"].startswith("www is behind Cloudflare")
    assert lead["steps"][1]["text"].startswith("lab and staging point straight at 198.51.100.7")
    assert lead["missing"] == ("nothing shows that 198.51.100.7 is the server behind www "
                               "(a CDN hides its origin from outside)")
    (action,) = lead["actions"]
    assert action["what"].startswith("Only accept web traffic on 198.51.100.7 from Cloudflare")
    assert action["owners"] == ["server / infrastructure admin", "CDN / proxy admin"]
    # Never an attack path, never fix-first
    assert not any("reached around" in p["title"] for p in out["paths"])
    assert "L2" not in out["fix_first"]["closes"]


def test_no_cdn_lead_unless_a_web_server_is_seen_on_the_own_ip():
    results = lab_results()
    results["fingerprint"]["hosts"] = {}  # nothing shows 198.51.100.7 answers web requests
    out, ev = run(results)
    assert cdn_lead(out) == []


def test_open_web_ports_count_as_a_web_server():
    results = lab_results()
    results["fingerprint"]["hosts"] = {}
    results["exposure"] = {"ips": {"198.51.100.7": {"shared_edge": False, "hosts": ["lab"], "ports": [22, 443],
                                                    "tags": [], "risky": [], "vulns": []}}}
    out, ev = run(results)
    (lead,) = cdn_lead(out)
    ports = next(e["id"] for e in ev if e["kind"] == "open_ports")
    assert ports in lead["steps"][1]["evidence"]
    results["exposure"]["ips"]["198.51.100.7"]["ports"] = [22, 25]  # no web port: no lead
    out, ev = run(results)
    assert cdn_lead(out) == []


def test_no_cdn_lead_when_nothing_or_everything_is_behind_the_cdn():
    results = lab_results()
    results["enrichment"]["hosts"].pop("www")  # no host behind a CDN
    out, ev = run(results)
    assert cdn_lead(out) == []
    results = lab_results()
    for h in ("lab", "staging"):  # every host behind the CDN: no server to go around to
        results["enrichment"]["hosts"][h] = {"ips": ["203.0.113.9"], "provider": "Cloudflare"}
    out, ev = run(results)
    assert cdn_lead(out) == []


def test_cdn_lead_never_points_at_a_private_ip():
    results = lab_results()
    for h in ("lab", "staging"):
        results["enrichment"]["hosts"][h] = {"ips": ["10.0.0.5"], "private_ips": ["10.0.0.5"], "provider": None}
    out, ev = run(results)
    assert cdn_lead(out) == []


def test_cdn_lead_in_a_big_scan_cites_only_the_hosts_it_names():
    results = lab_results()
    for i in range(20):
        results["subdomains"].append(f"shop{i}")
        results["enrichment"]["hosts"][f"shop{i}"] = {"ips": ["203.0.113.9"], "provider": "Cloudflare"}
    out, ev = run(results)
    (lead,) = cdn_lead(out)
    assert "and 18 more" in lead["title"]  # 21 hosts behind the CDN, 3 named
    assert len(lead["steps"][0]["evidence"]) == 3


def test_missing_line_says_none_found_only_when_shodan_was_asked():
    results = lab_results()
    results["exposure"] = {"ips": {}, "nothing_seen": {"198.51.100.7": {"hosts": ["lab", "staging"]}}}
    out, ev = run(results)
    assert side_doors(out)[0]["missing"] == ("nothing shows a way into this host yet "
                                             "(no risky open service or known CVE on 198.51.100.7)")
    results["enrichment"]["hosts"].pop("staging")  # now the version lead, also after a Shodan lookup
    out, ev = run(results)
    (lead,) = other_leads(out)
    assert lead["missing"] == "no known CVE is matched to 198.51.100.7 in this scan, so the versions are unverified"


def marionnaud_results():
    """The Marionnaud shape: www behind the CDN, autodiscover on Microsoft 365,
    a Google front end host, and one server of the target's own, each with a
    web server seen on it."""
    results = lab_results()
    extra = {"autodiscover": (["52.96.79.8", "52.96.242.40"], "Microsoft/Azure"),
             "ecom": (["216.239.32.21", "216.239.34.21"], "Google")}
    for h, (ips, provider) in extra.items():
        results["subdomains"].append(h)
        results["enrichment"]["hosts"][h] = {"ips": ips, "provider": provider}
        results["fingerprint"]["hosts"][h] = {
            "collected_at": None, "status": 200, "header_issues": [],
            "techs": [{"tech": "nginx", "version": "", "evidence": "Server header"}]}
    return results


def test_no_cdn_lead_through_microsoft_365_or_googles_front_end():
    out, ev = run(marionnaud_results())
    assert [p["title"] for p in cdn_lead(out)] == [
        "Check whether www can be reached around Cloudflare through 198.51.100.7"]


def test_without_the_address_lists_those_hosts_were_cdn_origins(monkeypatch):
    # The removal test: the lists are what keeps the 4 noise origins out
    # (one grouped lead since v1.24, so they show up as its origins)
    from monomi import internetdb
    monkeypatch.setattr(internetdb, "THIRD_PARTY_RANGES", [])
    out, ev = run(marionnaud_results())
    [lead] = cdn_lead(out)
    assert len(lead["targets"]["ips"]) == 5


def two_origin_results(origins=2):
    """lab_results() plus more servers of the target's own, each with a web
    server seen on it (the fingerprint), and www still behind the CDN."""
    results = lab_results()
    for n in range(1, origins):
        name, ip = f"app{n}", f"198.51.100.{100 + n}"
        results["subdomains"].append(name)
        results["enrichment"]["hosts"][name] = {"ips": [ip], "provider": "DigitalOcean"}
        results["fingerprint"]["hosts"][name] = {
            "collected_at": None, "status": 200, "header_issues": [],
            "techs": [{"tech": "nginx", "version": None, "evidence": "Server header"}]}
    return results


def test_one_cdn_lead_lists_every_origin():
    # v1.24: one question ("can www be reached around Cloudflare?"), one lead,
    # every origin candidate in it, in rank order (here IP as numbers)
    out, ev = run(two_origin_results())
    [lead] = cdn_lead(out)
    assert lead["title"] == "Check whether www can be reached around Cloudflare through any of 2 origin servers"
    assert lead["targets"]["ips"] == ["198.51.100.7", "198.51.100.101"]
    assert lead["targets"]["origins"] == [{"ip": "198.51.100.7", "hosts": ["lab", "staging"]},
                                          {"ip": "198.51.100.101", "hosts": ["app1"]}]
    assert lead["targets"]["hosts"] == ["lab", "staging", "app1"]
    assert lead["targets"]["fronted"] == ["www"] and lead["targets"]["cdn"] == "Cloudflare"
    # One action per origin: each one has to stop answering direct traffic
    assert [a["what"].split(" from ")[0] for a in lead["actions"]] == [
        "Only accept web traffic on 198.51.100.7", "Only accept web traffic on 198.51.100.101"]


def test_one_origin_keeps_the_single_origin_title():
    out, ev = run(lab_results())
    [lead] = cdn_lead(out)
    assert lead["title"] == "Check whether www can be reached around Cloudflare through 198.51.100.7"
    assert lead["targets"]["origins"] == [{"ip": "198.51.100.7", "hosts": ["lab", "staging"]}]


def test_many_origin_servers_are_one_lead_not_many():
    # The Exoscale case: 13 servers of the target's own, one CDN-fronted host
    from monomi.paths import MAX_PATHS
    out, ev = run(two_origin_results(origins=MAX_PATHS + 3))
    [lead] = cdn_lead(out)
    assert len(lead["targets"]["ips"]) == MAX_PATHS + 3
    assert out["more_leads"] == 0    # nothing crowded out of the cap


def test_each_cdn_gets_its_own_lead():
    results = lab_results()
    results["subdomains"].append("shop")
    results["enrichment"]["hosts"]["shop"] = {"ips": ["150.171.109.153"], "provider": "Microsoft/Azure",
                                              "canonical": "mr-a02.tm-azurefd.net"}
    out, ev = run(results)
    assert sorted(p["targets"]["cdn"] for p in cdn_lead(out)) == ["Azure Front Door", "Cloudflare"]
    assert {tuple(p["targets"]["fronted"]) for p in cdn_lead(out)} == {("shop",), ("www",)}


# --- v1.17: dangling NS delegation (rule "dangling_ns") ---

def lame_delegation(grade="theoretical", provider="AWS Route 53", ns_ips=("205.251.192.127", "205.251.194.214"),
                    detail="lame delegation"):
    """One ns_delegations record, as takeover.check_hosts() returns it."""
    return {"cut": "local-dev.lab", "hosts": ["alice.local-dev.lab", "bob.local-dev.lab"],
            "ns_ips": list(ns_ips), "detail": detail,
            "collected_at": None, "grade": grade, "provider": provider}


def lame_results(**kw):
    results = lab_results()
    results["takeover"]["ns_delegations"] = [lame_delegation(**kw)]
    return results


def dangling_items(out):
    return [i for i in out["paths"] + out["leads"] + out["set_aside"] if i["rule"] == "dangling_ns"]


def test_theoretical_delegation_is_a_low_lead_never_a_path():
    results = lame_results()
    out = build_paths(results, build_evidence(results))
    items = dangling_items(out)
    assert len(items) == 1 and items[0] in out["leads"]
    lead = items[0]
    assert lead["severity"] == "Low"
    assert "AWS Route 53" in lead["missing"] and "impractical" in lead["missing"]
    assert lead["targets"]["cut"] == "local-dev.lab"
    assert lead["targets"]["grade"] == "theoretical"
    assert lead["targets"]["hosts"] == ["alice.local-dev.lab", "bob.local-dev.lab"]


def test_unrecognized_delegation_is_a_medium_lead_to_investigate():
    # nameservers on no pooled service Monomi knows (v1.28.1: the grade comes from the IPs)
    results = lame_results(grade="investigate", provider=None, ns_ips=["198.51.100.9"])
    out = build_paths(results, build_evidence(results))
    lead = dangling_items(out)[0]
    assert lead in out["leads"] and lead["severity"] == "Medium"
    assert "authoritative query" in lead["missing"]


def test_a_saved_scan_that_missed_an_ipv6_route53_nameserver_is_regraded():
    """PlayStation (prodlines21): scans before v1.28.1 kept no IPv6 nameserver, so
    the cut came out "investigate" (Medium). The resolver's text still names it."""
    detail = ("EDE(22): No Reachable Authority at delegation local-dev.lab. EDE(23): Network Error "
              "[2600:9000:5307:c200::1]:53 returned REFUSED for local-dev.lab CNAME")
    results = lame_results(grade="investigate", provider=None, ns_ips=[], detail=detail)
    out = build_paths(results, build_evidence(results))
    lead = dangling_items(out)[0]
    assert lead["severity"] == "Low" and "AWS Route 53" in lead["missing"]
    assert lead["targets"]["grade"] == "theoretical"
    assert lead["targets"]["ns_ips"] == ["2600:9000:5307:c200::1"]


def test_no_delegations_no_dangling_lead():
    results = lab_results()
    out = build_paths(results, build_evidence(results))
    assert dangling_items(out) == []


def vendor_results():
    """lab_results() plus, like the v1.22 field runs: a careers site on a known
    vendor, a photo partner on a vendor no list knows, and an origin on the
    target's own AWS load balancer. Each answers web requests (a fingerprint)."""
    results = lab_results()
    extra = {
        "careers": ("198.51.100.21", "lab.wd3.myworkdayjobs.com"),
        "photos": ("198.51.100.22", "lab.photo-partner.invalid"),
        "origin": ("198.51.100.23", "web-1a2b.eu-west-1.elb.amazonaws.com"),
    }
    for h, (ip, cname) in extra.items():
        results["subdomains"].append(h)
        results["enrichment"]["hosts"][h] = {"ips": [ip], "provider": "AWS", "canonical": cname}
        results["fingerprint"]["hosts"][h] = {
            "collected_at": None, "status": 200, "header_issues": [],
            "techs": [{"tech": "nginx", "version": None, "evidence": "Server header"}]}
    return results


def test_cdn_leads_skip_vendor_platforms_and_keep_rented_cloud():
    out, ev = run(vendor_results())
    [lead] = cdn_lead(out)
    assert lead["targets"]["ips"] == ["198.51.100.23", "198.51.100.7"]   # rented load balancer first
    assert not {"198.51.100.21", "198.51.100.22"} & set(lead["targets"]["ips"])


def test_an_unknown_vendor_is_set_aside_with_its_cname_named():
    out, ev = run(vendor_results())
    aside = [p for p in out["set_aside"] if p["rule"] == "around_cdn"]
    assert [p["targets"]["ips"] for p in aside] == [["198.51.100.22"]]
    assert aside[0]["gate"]["failed"][0]["check"] == 2
    assert "photos -> lab.photo-partner.invalid" in aside[0]["why"]
    # A known vendor is third-party hosting, like Microsoft 365: no candidate at all
    assert not any("198.51.100.21" in p["title"] for p in out["set_aside"] + out["leads"])


def test_without_the_cnames_vendor_sites_were_cdn_leads():
    # The removal test: without the CNAMEs (how every scan looked before
    # v1.23), the careers and photo sites are around-the-CDN leads again
    results = vendor_results()
    for h in ("careers", "photos", "origin"):
        del results["enrichment"]["hosts"][h]["canonical"]
    out, ev = run(results)
    ips = {ip for p in cdn_lead(out) for ip in p["targets"]["ips"]}
    assert {"198.51.100.21", "198.51.100.22", "198.51.100.23"} <= ips


def test_without_the_cloud_list_the_load_balancer_is_set_aside(monkeypatch):
    # The cloud list is what keeps a rented load balancer a lead
    from monomi import internetdb
    monkeypatch.setattr(internetdb, "CLOUD_INFRA_CNAMES", [])
    out, ev = run(vendor_results())
    assert not any("198.51.100.23" in p["targets"]["ips"] for p in cdn_lead(out))
    assert any("198.51.100.23" in p["targets"]["ips"] for p in out["set_aside"] if p["rule"] == "around_cdn")


def test_a_cdn_known_by_cname_is_named_in_the_lead():
    # The Superdrug dev portal: behind Front Door by CNAME, provider "Microsoft/Azure"
    results = lab_results()
    results["enrichment"]["hosts"]["www"] = {"ips": ["150.171.109.153"], "provider": "Microsoft/Azure",
                                             "canonical": "mr-a02.tm-azurefd.net"}
    out, ev = run(results)
    lead = cdn_lead(out)[0]
    assert lead["targets"]["cdn"] == "Azure Front Door"
    assert "around Azure Front Door" in lead["title"]


def many_server_results():
    """lab_results() plus 12 servers that each carry a dev host next to a
    production site (a side door lead each), and one carrying a VPN host on
    the highest IP: more leads than the cap (MAX_PATHS) shows. "vpn" sorts
    after "devN", so without the ranking it's built, and cut, last."""
    results = lab_results()
    servers = [(f"dev{n}", f"site{n}", f"198.51.100.{100 + n}") for n in range(1, 13)]
    servers.append(("vpn", "home", "198.51.100.200"))
    for risky, prod, ip in servers:
        for name in (risky, prod):
            results["subdomains"].append(name)
            results["enrichment"]["hosts"][name] = {"ips": [ip], "provider": "DigitalOcean"}
    return results


def side_door_leads(out):
    return [p for p in out["leads"] if p["rule"] == "side_door"]


def test_a_login_hosts_lead_survives_the_cut():
    out, ev = run(many_server_results())
    assert out["more_leads"] > 0
    assert side_door_leads(out)[0]["targets"]["hosts"] == ["vpn"]   # access ranks before non-production


def test_the_hosts_behind_cut_leads_are_named():
    out, ev = run(many_server_results())
    shown = {h for p in out["leads"] for h in p["targets"]["hosts"]}
    assert out["more_leads_hosts"] and not set(out["more_leads_hosts"]) & shown
    # The dev servers are kept by IP as numbers: .101 to .109 before .110, .111, .112
    kept = [p["targets"]["ips"][0] for p in side_door_leads(out) if p["targets"]["hosts"][0].startswith("dev")]
    assert kept == sorted(kept, key=lambda ip: int(ip.rsplit(".", 1)[1]))
    assert "dev12" in out["more_leads_hosts"]


def test_without_the_lead_order_the_login_host_was_cut(monkeypatch):
    # The removal test: rank ties the old way (as built) and the VPN host's lead is cut
    from monomi import paths
    monkeypatch.setattr(paths, "_lead_order", lambda lead, results: 0)
    out, ev = run(many_server_results())
    assert not any(p["targets"]["hosts"] == ["vpn"] for p in out["leads"])
    assert "vpn" in out["more_leads_hosts"]


def test_a_rented_load_balancer_is_the_first_origin_tried():
    out, ev = run(vendor_results())
    [lead] = cdn_lead(out)
    assert lead["targets"]["origins"][0] == {"ip": "198.51.100.23", "hosts": ["origin"]}


def test_no_cut_means_no_hosts_named():
    out, ev = run(lab_results())
    assert out["more_leads"] == 0 and out["more_leads_hosts"] == []


# --- v1.27: files served by mistake (rule "exposed_file", from --content) ---

def found_file(host, path, kind, severity, what, scheme="https"):
    """One "found" record, as content.check_host() returns it."""
    return {"path": path, "url": f"{scheme}://{host}{path}", "kind": kind, "severity": severity,
            "what": what, "status": 200}


def content_results(found_by_host, base=None):
    """The lab, plus a --content run that found these files on these hosts."""
    results = base or lab_results()
    results["content"] = {"hosts": {
        h: {"host": h, "scheme": "https", "found": found, "leads": [], "untrusted": [],
            "calibration": [404, 404, 404], "tried": 155, "requests": 158, "stopped": None,
            "https_error": None, "collected_at": "2026-11-24T00:00:00Z"}
        for h, found in found_by_host.items()}}
    return results


GIT_HEAD = ("/.git/HEAD", "git_head", "source", "a Git HEAD file (the repository can likely be downloaded)")
ENV = ("/.env", "env", "secrets", "an environment file with 12 settings, 3 named like secrets")
PHPINFO = ("/phpinfo.php", "phpinfo", "info", "a phpinfo() page")


def file_paths(out):
    return [p for p in out["paths"] + out["leads"] + out["set_aside"] if p["rule"] == "exposed_file"]


def test_found_files_on_one_host_are_one_path():
    out, ev = run(content_results({"staging": [found_file("staging", *ENV), found_file("staging", *GIT_HEAD)]}))
    [p] = file_paths(out)
    assert p in out["paths"] and p["gate"]["failed"] == []
    assert p["title"] == "Read the files staging serves by mistake"
    assert p["severity"] == "High"
    assert p["targets"] == {"hosts": ["staging"], "ips": ["198.51.100.7"], "scheme": "https", "files": [
        {"path": "/.env", "url": "https://staging/.env", "kind": "env", "severity": "secrets"},
        {"path": "/.git/HEAD", "url": "https://staging/.git/HEAD", "kind": "git_head", "severity": "source"}]}
    # one fix per file, and the secrets file says to change what it held
    assert [a["what"] for a in p["actions"]] == [
        "Remove /.env from staging or block it in the web server, then change every secret it held",
        "Remove /.git/HEAD from staging or block it in the web server"]
    facts = {e["id"]: e for e in ev}
    cited = [facts[i] for i in p["steps"][0]["evidence"]]
    assert [(f["kind"], f["host"]) for f in cited] == [("exposed_file", "staging")] * 2
    # the worst file decides the second step: secrets beats source
    assert p["steps"][1]["text"].startswith("An attacker downloads them and uses the passwords or keys")


def test_the_evidence_says_what_a_file_is_never_what_it_holds():
    _, ev = run(content_results({"staging": [found_file("staging", *ENV)]}))
    [fact] = [e for e in ev if e["kind"] == "exposed_file"]
    assert fact["fact"] == ("staging serves /.env to anyone: an environment file with 12 settings, "
                            "3 named like secrets (secrets)")
    assert fact["sources"][0]["name"] == "content discovery (active GET)"
    assert fact["owners"] == ["web app team", "server / infrastructure admin"]


def test_two_hosts_are_two_paths_and_info_only_is_medium():
    out, _ = run(content_results({"staging": [found_file("staging", *GIT_HEAD)],
                                  "lab": [found_file("lab", *PHPINFO)]}))
    by_host = {p["targets"]["hosts"][0]: p for p in file_paths(out)}
    assert set(by_host) == {"staging", "lab"}
    assert by_host["staging"]["severity"] == "High" and by_host["lab"]["severity"] == "Medium"
    assert by_host["lab"]["outcome"].startswith("A map of the server's internals")


def test_leads_alone_make_no_path():
    results = content_results({"staging": []})
    results["content"]["hosts"]["staging"]["leads"] = [{"path": "/admin", "url": "https://staging/admin",
                                                        "status": 401, "length": 0, "auth": "Basic"}]
    out, ev = run(results)
    assert file_paths(out) == [] and not [e for e in ev if e["kind"] == "exposed_file"]


def test_a_file_behind_a_cdn_is_still_the_targets_own():
    # www is behind Cloudflare: the CDN only passes the file on, so it stays a finding
    out, _ = run(content_results({"www": [found_file("www", *ENV)]}))
    [p] = file_paths(out)
    assert p in out["paths"], p["gate"]
    assert p["targets"]["ips"] == ["203.0.113.9"]


def test_a_file_on_third_party_hosting_is_set_aside():
    results = lab_results()
    results["subdomains"].append("shop")
    results["enrichment"]["hosts"]["shop"] = {"ips": ["23.227.38.65"], "provider": "Shopify"}
    out, _ = run(content_results({"shop": [found_file("shop", *GIT_HEAD)]}, base=results))
    [p] = file_paths(out)
    assert p in out["set_aside"]
    assert p["gate"]["failed"][0]["name"] == "the target's own"


def test_without_leaving_cdn_ips_out_a_cdn_file_was_set_aside(monkeypatch):
    # The removal test: hand the gate every not-own IP (CDN edges too) and
    # the .env behind Cloudflare is wrongly set aside as Cloudflare's
    from monomi import gate as gatemod, paths
    real = gatemod.not_own_ips
    monkeypatch.setattr(paths.gate, "not_own_ips",
                        lambda results: {ip: "third-party hosting (any)" for ip in real(results)})
    out, _ = run(content_results({"www": [found_file("www", *ENV)]}))
    [p] = file_paths(out)
    assert p in out["set_aside"]


def test_an_out_of_scope_host_with_files_is_set_aside():
    from monomi import scope as scopemod
    results = content_results({"staging": [found_file("staging", *ENV)]})
    ev = build_evidence(results)
    out = build_paths(results, ev, scopemod.from_bytes(b"lab\nwww\n!staging\n"))
    [p] = file_paths(out)
    assert p in out["set_aside"] and p["gate"]["failed"][0]["name"] == "in scope"


# --- v1.27.1: exposed files on a side-door host ---

def side_door(out):
    [p] = [p for p in out["paths"] + out["leads"] if p["rule"] == "side_door"]
    return p


def test_a_readable_secrets_file_makes_the_side_door_an_attack_path():
    out, ev = run(content_results({"staging": [found_file("staging", *ENV)]}))
    p = side_door(out)
    assert p in out["paths"] and p["gate"]["failed"] == []
    assert p["title"] == "Use staging as a side door into 198.51.100.7"
    facts = {e["id"]: e for e in ev}
    step = next(s for s in p["steps"] if "/.env" in s["text"])
    assert step["label"] == "Observed"
    assert step["text"] == ("staging/.env is readable by anyone and holds passwords or keys an "
                            "attacker can log in with")
    assert [facts[i]["kind"] for i in step["evidence"]] == ["exposed_file"]


def test_source_alone_is_a_lead_step_and_keeps_the_side_door_a_lead():
    out, _ = run(content_results({"staging": [found_file("staging", *GIT_HEAD)]}))
    p = side_door(out)
    assert p in out["leads"] and p["title"].startswith("Check whether staging is a side door")
    step = next(s for s in p["steps"] if "/.git/HEAD" in s["text"])
    assert step["label"] == "Lead" and step["text"].startswith("staging/.git/HEAD lets anyone download")
    assert p["missing"].endswith("the code served at staging/.git/HEAD may hold passwords, but that isn't shown")


def test_secrets_and_source_together_give_both_steps():
    out, _ = run(content_results({"staging": [found_file("staging", *ENV), found_file("staging", *GIT_HEAD)]}))
    p = side_door(out)
    assert p in out["paths"]
    labels = {s["label"] for s in p["steps"] if "staging/." in s["text"]}
    assert labels == {"Observed", "Lead"}
    # the side door's fix stays one action per risky host; the file fixes live on the exposed_file path
    assert [a["what"] for a in p["actions"]] == ["Take staging off the internet or restrict who can reach it"]


def test_info_files_and_files_on_the_production_host_dont_open_the_side_door():
    out, _ = run(content_results({"staging": [found_file("staging", *PHPINFO)],
                                  "lab": [found_file("lab", *ENV)]}))
    p = side_door(out)
    assert p in out["leads"]
    assert not any("/.env" in s["text"] or "phpinfo" in s["text"] for s in p["steps"])


def test_without_the_secrets_door_the_side_door_stays_a_lead(monkeypatch):
    # The removal test: drop exposed_file facts before rule E reads them and
    # the side door falls back to a lead, as in v1.27.0
    from monomi import paths
    real = paths._by_kind

    def no_files(evidence):
        kinds = real(evidence)
        kinds.pop("exposed_file", None)
        return kinds
    monkeypatch.setattr(paths, "_by_kind", no_files)
    out, _ = run(content_results({"staging": [found_file("staging", *ENV)]}))
    assert side_door(out) in out["leads"]


# --- v1.27.2: taking a host offline closes the files it serves ---

def test_taking_the_side_door_host_offline_also_closes_its_files_path():
    out, _ = run(content_results({"staging": [found_file("staging", *ENV), found_file("staging", *GIT_HEAD)]}))
    files = next(p for p in out["paths"] if p["rule"] == "exposed_file")
    door = next(p for p in out["paths"] if p["rule"] == "side_door")
    fix = out["fix_first"]
    assert [a["what"] for a in fix["actions"]] == ["Take staging off the internet or restrict who can reach it"]
    # in path order, and it beats the email fix (which closes one path)
    assert fix["closes"] == sorted([files["id"], door["id"]], key=lambda i: int(i[1:]))
    assert fix["partial"] == [] and fix["still_required_actions"] == []
    assert fix_first_parts(fix)["closes"] == "closes " + ", ".join(fix["closes"])


def test_offline_closes_only_the_files_on_that_host():
    results = content_results({"staging": [found_file("staging", *ENV)], "lab": [found_file("lab", *GIT_HEAD)]})
    results.pop("email")
    out, _ = run(results)
    by_host = {p["targets"]["hosts"][0]: p["id"] for p in out["paths"] if p["rule"] == "exposed_file"}
    door = next(p for p in out["paths"] if p["rule"] == "side_door")
    fix = out["fix_first"]
    assert fix["actions"][0]["what"].startswith("Take staging off the internet")
    assert set(fix["closes"]) == {by_host["staging"], door["id"]}   # never lab's files


def test_offline_still_closes_the_files_when_the_side_door_needs_a_patch_too():
    # A CVE on the server: the side door needs two fixes, but taking staging
    # offline still closes staging's files outright
    from monomi import paths
    out, _ = run(with_cves(content_results({"staging": [found_file("staging", *ENV),
                                                        found_file("staging", *GIT_HEAD)]})))
    door = next(p for p in out["paths"] if p["rule"] == "side_door")
    files = next(p for p in out["paths"] if p["rule"] == "exposed_file")
    assert len(door["actions"]) == 2 and len(files["actions"]) == 2  # no single fix closes either
    key = tuple(door["actions"][0]["evidence"])
    fix = paths._fix_first([files, door], {key: "staging"})
    assert fix["actions"] == [door["actions"][0]]
    assert fix["closes"] == [files["id"]]
    assert fix["partial"] == [{"path": door["id"], "of": 2}]
    assert fix["still_required_actions"] == [door["actions"][1]]   # the server still needs its patch


def test_without_the_offline_link_fix_first_closed_only_the_side_door():
    # The removal test: build fix-first the v1.27.1 way and the files path is left out
    from monomi import paths
    out, _ = run(content_results({"staging": [found_file("staging", *ENV)]}))
    old = paths._fix_first(out["paths"])
    door = next(p for p in out["paths"] if p["rule"] == "side_door")
    files = next(p for p in out["paths"] if p["rule"] == "exposed_file")
    assert files["id"] not in (old or {}).get("closes", []) and files["id"] in out["fix_first"]["closes"]
    assert door["id"] in out["fix_first"]["closes"]


# --- v1.28: origins named for the hosts behind the CDN are tried first ---
# Dotted names here on purpose: the dots are what's tested, and this arrives as
# a patch (git am), never copied by hand from chat.

def named_origin_results():
    """PlayStation-like: api.bridges behind the CDN, and among the target's own
    servers one named for it (origin-api.bridges), one sharing a word with it
    (bridges-metrics) and one unrelated (stage.haiku)."""
    results = lab_results()
    results["subdomains"].append("api.bridges")
    results["enrichment"]["hosts"]["api.bridges"] = {"ips": ["203.0.113.9"], "provider": "Cloudflare"}
    for name, ip in [("stage.haiku", "198.51.100.101"), ("bridges-metrics", "198.51.100.120"),
                     ("origin-api.bridges", "198.51.100.150")]:
        results["subdomains"].append(name)
        results["enrichment"]["hosts"][name] = {"ips": [ip], "provider": "DigitalOcean"}
        results["fingerprint"]["hosts"][name] = {
            "collected_at": None, "status": 200, "header_issues": [],
            "techs": [{"tech": "nginx", "version": None, "evidence": "Server header"}]}
    return results


def test_an_origin_named_for_a_fronted_host_is_tried_first():
    out, ev = run(named_origin_results())
    [lead] = cdn_lead(out)
    # origin-api.bridges first, then the one sharing "bridges", then the rest as before (IP order)
    assert lead["targets"]["ips"] == ["198.51.100.150", "198.51.100.120", "198.51.100.7", "198.51.100.101"]
    assert [o["hosts"] for o in lead["targets"]["origins"]][:2] == [["origin-api.bridges"], ["bridges-metrics"]]
    # the actions follow the same order, and nothing was dropped or added
    assert lead["actions"][0]["what"].startswith("Only accept web traffic on 198.51.100.150")
    assert len(lead["actions"]) == 4


@pytest.mark.parametrize("origin,expected", [
    ("origin-api.bridges.example.com", (0, 0)),       # origin-X
    ("origin.api.bridges.example.com", (0, 0)),       # origin.X
    ("api-origin.bridges.example.com", (0, 0)),       # X-origin, inside the name
    ("bee-stg-origin.example.com", (0, 0)),           # X-origin, whole name
    ("origin-us-west-1.io.example.com", (1, 0)),      # named "origin", for no fronted host
    ("payments-eu-origin.example.com", (1, -1)),      # named "origin" and shares "payments"
    ("commerce-api.direct-stage.example.com", (2, -2)),  # shares "commerce" and "direct"
    ("bridges-metrics.example.com", (2, -1)),         # shares "bridges"
    ("bee-stg-mon.example.com", (2, -1)),             # shares "bee"; "stg" is an environment word
    ("stage.haiku.example.com", (3, 0)),              # "stage" alone says nothing
    ("api.dev.example.com", (3, 0)),                  # nor do "api" and "dev"
])
def test_name_match(origin, expected):
    fronted = ["api.bridges.example.com", "bee-stg.example.com", "commerce-api.direct.example.com",
               "payments.example.com", "login.stage.example.com"]
    assert _name_match([origin], fronted, "example.com") == expected


def test_name_match_takes_the_best_of_an_origins_hosts():
    hosts = ["stage.haiku.example.com", "origin-api.bridges.example.com"]
    assert _name_match(hosts, ["api.bridges.example.com"], "example.com") == (0, 0)


def many_vendor_results():
    """vendor_results() plus, like PlayStation (v1.29.3): more vendor-named
    servers (API Gateway, Mailgun, a China CDN) and a second CDN in front."""
    results = vendor_results()
    extra = {
        "upload": ("198.51.100.31", "d-9vk0q06l54.execute-api.us-west-2.amazonaws.com"),
        "email": ("198.51.100.32", "mailgun.org"),
        "cn": ("198.51.100.33", "cn.lab.example.w.kunlungr.com"),
        "search": ("198.51.100.34", "domainwww1.customer.ne.jp"),
    }
    for h, (ip, cname) in extra.items():
        results["subdomains"].append(h)
        results["enrichment"]["hosts"][h] = {"ips": [ip], "provider": "unknown", "canonical": cname}
        results["fingerprint"]["hosts"][h] = {
            "collected_at": None, "status": 200, "header_issues": [],
            "techs": [{"tech": "nginx", "version": None, "evidence": "Server header"}]}
    return results


def test_many_vendor_servers_share_one_short_reason():
    out, ev = run(many_vendor_results())
    aside = [p for p in out["set_aside"] if p["rule"] == "around_cdn"]
    # API Gateway and Mailgun are known platforms (v1.29.4): left out like Workday, not listed
    assert aside and len(aside[0]["targets"]["ips"]) == 3
    why = aside[0]["why"]
    # every vendor named once, by its domain; two CNAMEs as examples, not all of them
    listed = why.split(", to ", 1)[1].split(" (e.g. ", 1)[0]
    assert listed == "customer.ne.jp, kunlungr.com, photo-partner.invalid"
    assert why.count(" -> ") == 2 and "likely vendors' platforms" in why
    assert len(why) < 400


def test_vendor_domain_keeps_second_level_suffixes():
    from monomi.paths import _vendor_domain
    assert _vendor_domain("d-9vk0q06l54.execute-api.us-west-2.amazonaws.com") == "amazonaws.com"
    assert _vendor_domain("domainwww1.customer.ne.jp") == "customer.ne.jp"
    assert _vendor_domain("x.example.co.uk.") == "example.co.uk"
    assert _vendor_domain("mailgun.org") == "mailgun.org"


def test_set_aside_items_with_one_reason_say_it_once(capsys):
    from monomi import cli
    same = "servers named only through CNAMEs outside lab.example, likely vendors' platforms"
    built = {"set_aside": [{"title": "Check A around Akamai", "why": same},
                           {"title": "Check B around Fastly", "why": same},
                           {"title": "Check C", "why": "out of scope"}]}
    cli.show_set_aside(built)
    out = capsys.readouterr().out
    assert out.count(same) == 1 and "(all 2: " in out
    assert "- Check C: out of scope" in out
    from monomi.paths import paths_appendix
    md = paths_appendix({"paths": [], "leads": [], **built})
    assert md.count(same) == 1 and "- Check C: out of scope" in md


def api_gateway_results():
    """PlayStation coreuploadtoken.sp-int.crs (v1.29.4): an API Gateway custom
    domain, CNAME to d-<id>.execute-api..., whose IP carries banner CVEs."""
    results = lab_results()
    results["enrichment"]["hosts"].pop("staging")
    results["subdomains"].remove("staging")
    results["email"]["verdict"]["verdict"] = "protected"
    results["subdomains"].append("upload")
    results["enrichment"]["hosts"]["upload"] = {
        "ips": ["52.25.236.1"], "provider": "AWS",
        "canonical": "d-vtua7qpot1.execute-api.us-west-2.amazonaws.com"}
    results["exposure"] = {"ips": {"52.25.236.1": {"shared_edge": False, "hosts": ["upload"], "ports": [80, 443],
                                                   "tags": [], "risky": [], "vulns": ["CVE-2099-0002"]}}}
    return results


def test_cves_on_api_gateway_are_amazons_not_the_targets():
    out, ev = run(api_gateway_results())
    assert not any("52.25.236.1" in p["title"] for p in out["paths"] + out["leads"])
    aside = next(p for p in out["set_aside"] if "52.25.236.1" in p["title"])
    assert aside["gate"]["failed"][0]["check"] == 2
    assert "a shared front door (AWS API Gateway)" in aside["why"]


def test_without_the_api_gateway_rule_it_was_an_attack_path(monkeypatch):
    # The removal test: how PlayStation's scan looked before v1.29.4 (P9).
    # Since v1.30 the vendor-CNAME check also catches it, so both go
    from monomi import gate, internetdb
    monkeypatch.setattr(internetdb, "SHARED_FRONT_DOOR_CNAME_PATTERNS", [])
    monkeypatch.setattr(gate, "vendor_cname_ips", lambda results: {})
    out, ev = run(api_gateway_results())
    assert any(p["title"] == "Exploit known flaws on 52.25.236.1" for p in out["paths"])


def test_without_the_api_gateway_rule_the_vendor_check_still_sets_it_aside(monkeypatch):
    # v1.30: a CNAME no list knows is still named, and still not the target's
    from monomi import internetdb
    monkeypatch.setattr(internetdb, "SHARED_FRONT_DOOR_CNAME_PATTERNS", [])
    out, ev = run(api_gateway_results())
    assert not any("52.25.236.1" in p["title"] for p in out["paths"] + out["leads"])
    aside = next(p for p in out["set_aside"] if p["title"] == "Exploit known flaws on 52.25.236.1")
    assert "likely a vendor's platform (named only through a CNAME to amazonaws.com)" in aside["why"]


# --- v1.30.2: FTP on a file-transfer host gets a note, never a new tier ---

def ftp_results(host="safetrans", risky=("21/FTP",)):
    results = lab_results()
    results["subdomains"].append(host)
    results["enrichment"]["hosts"][host] = {"ips": ["198.51.100.51"], "provider": "unknown"}
    results["exposure"] = {"ips": {"198.51.100.51": {
        "shared_edge": False, "hosts": [host], "ports": [21, 22, 443], "tags": [], "risky": list(risky),
        "vulns": []}}}
    return results


def ftp_path(out):
    return next(p for p in out["paths"] + out["leads"] if p["rule"] == "exposed_service")


def test_ftp_on_a_file_transfer_host_carries_a_note():
    out, _ = run(ftp_results())
    p = ftp_path(out)
    assert p in out["paths"]   # still an attack path: the note never changes the tier
    assert any(n.startswith("FTP is expected on a host named like a file-transfer service")
               for n in p["gate"]["notes"])


@pytest.mark.parametrize("host,risky", [("safetransvalidate", ("21/FTP",)), ("www2", ("21/FTP",)),
                                        ("safetrans", ("21/FTP", "3389/RDP"))])
def test_no_note_for_other_names_or_other_services(host, risky):
    out, _ = run(ftp_results(host, risky))
    assert not any("file-transfer" in n for n in ftp_path(out)["gate"]["notes"])


def test_without_the_file_transfer_words_there_was_no_note(monkeypatch):
    from monomi import paths as mod
    monkeypatch.setattr(mod, "FILE_TRANSFER_WORDS", [])
    out, _ = run(ftp_results())
    assert not any("file-transfer" in n for n in ftp_path(out)["gate"]["notes"])
