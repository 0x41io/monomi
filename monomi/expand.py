"""Find more of the target's own hosts from the ones already found (v1.31.0).

Two DNS-only steps, from a real bug bounty run where BBOT found live hosts
Monomi missed (issue #35). Neither sends anything to the target's servers:
they ask DNS, like --enrich already does, which is why they run with it.

- Parent names: for a found host like a.b.example.com, the names between it
  and the target (b.example.com) are often hosts too. A parent counts only if
  it resolves to an address. DNS says b.example.com "exists" whenever
  a.b.example.com does, even with nothing behind it (an "empty non-terminal"),
  so existing isn't enough.
- Reverse DNS: the PTR record of each public address the found hosts resolve
  to. Whoever controls an address sets its PTR, and can set it to anything,
  so a name counts only if it is under the target AND resolves back to that
  same address (forward-confirmed reverse DNS).

Capped at one round: no parents of names found here, and no reverse DNS of
their addresses. Each step looks up at most a fixed number of names, and says
so when it stops early. Hosts found here go through every later check like
any other (wildcard filter, scope, evidence model, validation gate).

Over MCP a call must answer within the Claude app's 60-second limit, so the
lookups run in batches and stop at a deadline (v1.31.1); what wasn't looked
up is said in "notes". The CLI passes no deadline.
"""

import ipaddress
import time
from concurrent.futures import ThreadPoolExecutor

from monomi import enrich
from monomi.threatintel import reverse_dns

PARENT = "parent name"
REVERSE = "reverse DNS"
MAX_PARENTS = 2000   # parent names looked up per scan
MAX_PTR_IPS = 1000   # addresses whose reverse DNS is looked up per scan
WORKERS = 32
BATCH = 64           # names (or addresses) per batch, so a deadline can stop between batches

# Swapped out in tests, so no test reaches real DNS (see conftest.py)
RESOLVE = enrich.resolve   # [names] -> {name: {"ips": [...], "canonical": ...}}
PTR = reverse_dns          # ip -> name or None


def _under(name: str, domain: str) -> bool:
    return name == domain or name.endswith("." + domain)


def _late(deadline: float | None) -> bool:
    return deadline is not None and time.monotonic() >= deadline


def _resolve(names: list[str], deadline: float | None) -> dict:
    """RESOLVE in batches, stopping at the deadline: names left out of the
    answer weren't looked up."""
    out = {}
    for i in range(0, len(names), BATCH):
        if _late(deadline):
            break
        out.update(RESOLVE(names[i:i + BATCH]))
    return out


def _cut(n: int, what: str) -> str:
    return f"{n} {what} not looked up: MCP time limit (the CLI looks up all)"


def parent_candidates(hosts: list[str], domain: str) -> dict[str, str]:
    """{parent name: the found host it was taken from}, for every name
    between a found host and the target (the target itself included), minus
    names already found. The host named is the first one (sorted) that has
    that parent, so the evidence line is the same on every run."""
    known = set(hosts)
    found = {}
    for host in sorted(hosts):
        if host == domain or not host.endswith("." + domain):
            continue
        labels = host[: -len(domain) - 1].split(".")
        for i in range(1, len(labels)):
            found.setdefault(".".join(labels[i:]) + "." + domain, host)
        found.setdefault(domain, host)
    return {name: child for name, child in sorted(found.items()) if name not in known}


def find_parents(hosts: list[str], domain: str, deadline: float | None = None) -> dict:
    """Parent names that resolve to an address. Returns {"found": {name: how
    it was found}, "checked": names looked up, "notes": [anything cut]}."""
    candidates = parent_candidates(hosts, domain)
    notes = []
    names = list(candidates)
    if len(names) > MAX_PARENTS:
        notes.append(f"{len(names) - MAX_PARENTS} more parent names not looked up "
                     f"(over the {MAX_PARENTS} limit)")
        names = names[:MAX_PARENTS]
    answers = _resolve(names, deadline)
    if len(answers) < len(names):
        notes.append(_cut(len(names) - len(answers), "parent names"))
    found = {}
    for name in names:
        ips = answers.get(name, {}).get("ips") or []
        if ips:
            shown = ", ".join(ips[:3]) + (f" and {len(ips) - 3} more" if len(ips) > 3 else "")
            found[name] = f"a parent name of {candidates[name]}, and it resolves to {shown}"
    return {"found": found, "checked": len(answers), "notes": notes}


def _ptr_all(ips: list[str], deadline: float | None) -> dict[str, str | None]:
    out = {}
    with ThreadPoolExecutor(max_workers=WORKERS) as pool:
        for i in range(0, len(ips), BATCH):
            if _late(deadline):
                break
            batch = ips[i:i + BATCH]
            out.update(zip(batch, pool.map(PTR, batch)))
    return out


def find_reverse(hosts: list[str], domain: str, deadline: float | None = None) -> dict:
    """Forward-confirmed reverse DNS names under the target that weren't
    found yet. Returns {"found": {name: how it was found}, "checked": addresses
    looked up, "unconfirmed": PTR names under the target that don't resolve
    back, "notes": [anything cut]}."""
    known = set(hosts)
    notes = []
    answers = _resolve(sorted(hosts), deadline)
    if len(answers) < len(hosts):
        notes.append(_cut(len(hosts) - len(answers), "found hosts' addresses"))
    address_of = {}   # ip -> the first found host (sorted) that resolves to it
    for host in sorted(hosts):
        for ip in answers.get(host, {}).get("ips") or []:
            try:
                public = ipaddress.ip_address(ip).is_global
            except ValueError:
                continue
            if public:   # a private address's PTR is someone's internal naming, not a host we can check
                address_of.setdefault(ip, host)
    ips = sorted(address_of)
    if len(ips) > MAX_PTR_IPS:
        notes.append(f"reverse DNS of {len(ips) - MAX_PTR_IPS} more addresses not looked up "
                     f"(over the {MAX_PTR_IPS} limit)")
        ips = ips[:MAX_PTR_IPS]
    ptrs = _ptr_all(ips, deadline)
    if len(ptrs) < len(ips):
        notes.append(_cut(len(ips) - len(ptrs), "addresses' reverse DNS names"))
    candidates = {}   # PTR name -> the address it came from
    for ip in ptrs:
        name = ptrs[ip]
        if name and _under(name, domain) and name not in known:
            candidates.setdefault(name, ip)
    forward = _resolve(sorted(candidates), deadline)
    if len(forward) < len(candidates):
        notes.append(_cut(len(candidates) - len(forward), "reverse DNS names (to confirm)"))
    found, unconfirmed = {}, 0
    for name, ip in sorted(candidates.items()):
        if name not in forward:
            continue   # not confirmed either way: left out, and said in notes
        if ip in (forward[name].get("ips") or []):
            found[name] = (f"the reverse DNS name of {ip} (an address of {address_of[ip]}), "
                           f"and it resolves back to {ip}")
        else:
            unconfirmed += 1
    return {"found": found, "checked": len(ptrs), "unconfirmed": unconfirmed, "notes": notes}
