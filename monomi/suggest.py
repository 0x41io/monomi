"""
Next checks: which check is worth running next, worked out from what this
scan found.

Suggestions only. Nothing here runs a check, sends a request or changes a
result: it reads the results and names the flags (and the MCP tool, when
there is one) that would add something, each with the reason from this
scan. A check that already ran is never suggested again.
"""

from monomi import internetdb, paths


def _own_ips(results: dict) -> dict:
    """The target's own public IPs -> the hosts on them (CDN edges, third-party
    hosting, shared front doors and private IPs left out)."""
    edge = paths._not_own_ips(results)
    own = {}
    for host, d in ((results.get("enrichment") or {}).get("hosts") or {}).items():
        for ip in d.get("ips", []):
            if ip not in edge and ip not in d.get("private_ips", []):
                own.setdefault(ip, []).append(host)
    return own


# How many hosts a suggestion names (v1.30.1): enough to aim the next check
NAMED_HOSTS = 20


def real_page_hosts(results: dict) -> list[str]:
    """Hosts whose page answered with HTTP 2xx, from --fingerprint or --probe
    (v1.30.1, issue #29): the only ones where exposed-files can find scripts
    and source maps, or content discovery has a real page to compare against.
    A 403, 404 or 503 answered, but it isn't a real page. Same rule as the
    header check, which judges 2xx responses only. For --probe, the final
    response after redirects counts."""
    hosts = set()
    for key in ("fingerprint", "probe"):
        for host, r in ((results.get(key) or {}).get("hosts") or {}).items():
            status = (r or {}).get("status")
            if isinstance(status, int) and 200 <= status < 300:
                hosts.add(host)
    return sorted(hosts)


def out_of_scope(results: dict) -> set[str]:
    """Hosts this scan's attack paths left out as out of scope (v1.30.2): not
    under the domain, or not allowed by the --scope file. An ACTIVE check is
    never suggested for them, since a program's scope says they may not be
    tested. Set by build_paths(), so a suggestion made before it (or over MCP,
    which has no scope file) has none to leave out."""
    return set((results.get("paths") or {}).get("out_of_scope_hosts") or [])


def _left_out(n: int) -> str:
    return f" ({n} out of scope left out)" if n else ""


def _count(n: int, one: str, many: str) -> str:
    return f"{n} {one if n == 1 else many}"


def next_checks(results: dict, cves_saved: bool = False) -> list[dict]:
    """[{"flag", "mcp_tool", "active", "why"}], most useful first. Empty = nothing to add.

    active: True when the check sends requests to the target's own servers
    (only --fingerprint does), so it should only be run where that's allowed.
    """
    out = []
    excluded = out_of_scope(results)

    def add(flag, mcp_tool, why, active=False, hosts=None):
        item = {"flag": flag, "mcp_tool": mcp_tool, "active": active, "why": why}
        if hosts is not None:
            item["hosts"] = hosts[:NAMED_HOSTS]  # the hosts it's about, so the next check targets them
        out.append(item)

    hosts = results.get("subdomains", [])
    target = results.get("target", "the domain")
    enr = results.get("enrichment")
    if enr is None:
        if hosts:
            add("--enrich", "enrich_hosts",
                f"{_count(len(hosts), 'hostname was', 'hostnames were')} found but not looked up: "
                "this shows which are live, their IPs and who hosts them")
    else:
        own = _own_ips(results)
        if own and "exposure" not in results:
            add("--ports", "check_ports",
                f"{_count(len(own), 'IP is a server', 'IPs are servers')} of the target's own, not a CDN: "
                "Shodan's records show open ports and known CVEs there (passive)")
        cnames = [h for h, d in enr["hosts"].items()
                  if d.get("canonical") or d.get("dns") == "dangling_cname"]
        if cnames and "takeover" not in results:
            add("--takeover", "check_takeover",
                f"{_count(len(cnames), 'hostname is a CNAME', 'hostnames are CNAMEs')} to another name: "
                "this checks whether any points at something deleted that an attacker could claim")
        every = sorted({h for hs in own.values() for h in hs})
        on_own = [h for h in every if h not in excluded]  # never an active check out of scope (v1.30.2)
        if on_own and "fingerprint" not in results:
            add("--fingerprint", "fingerprint_hosts",
                f"{_count(len(on_own), 'host sits', 'hosts sit')} on the target's own servers"
                f"{_left_out(len(every) - len(on_own))}: one homepage "
                "request each shows the web server, its version and its security headers", active=True)
    # Hosts that served a real page (HTTP 2xx): from --fingerprint, or --probe
    # (v1.25). Only those (v1.30.1, issue #29): a 403 or 503 answered, but
    # there's no page there for exposed-files or content discovery to read
    all_pages = real_page_hosts(results)
    pages = [h for h in all_pages if h not in excluded]
    cut = _left_out(len(all_pages) - len(pages))
    if pages and "exposed_files" not in results:
        add("--exposed-files", "check_exposed_files",
            f"{_count(len(pages), 'host served', 'hosts served')} a real page (HTTP 2xx){cut}: this checks "
            "whether any serve a public API spec (OpenAPI/Swagger) or a JavaScript source map",
            active=True, hosts=pages)
    if pages and "content" not in results:
        from monomi import content
        add("--content", "discover_content",
            f"{_count(len(pages), 'host served', 'hosts served')} a real page (HTTP 2xx){cut}: content "
            f"discovery tries about {len(content.PATHS)} paths on each (an exposed .git or .env, backups, "
            "debug pages, admin panels) and counts a file only when its content is the real thing",
            active=True, hosts=pages)
    if "email" not in results:
        add("--email", "check_email_auth",
            f"not checked yet: whether someone can send email pretending to be {target} (DNS lookups only)")
    exp = results.get("exposure") or {}
    cves = {c for d in exp.get("ips", {}).values() if internetdb.is_own(d) for c in d.get("vulns", [])}
    if cves and not cves_saved:
        add("--cves FILE", None,
            f"{_count(len(cves), 'known CVE was', 'known CVEs were')} found: this saves them to a file "
            "that kaidoku --file FILE can explain")
    return out
