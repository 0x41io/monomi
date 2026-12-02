"""
HackerTarget host search collector (api.hackertarget.com/hostsearch), v1.32.

HackerTarget's DNS data: hostnames under a domain with the address each was
seen on. One request per scan, to their API, never to the target: 100%
passive. From a real bug bounty run where it found 10 live hosts no other
source had (issue #35).

The free API needs no key but allows 50 requests a day per IP address. A
multi-domain sweep could use them all, so MONOMI stops at 45 in any 24 hours
(shared by every run, like the other sources' pacing) and keeps a few for you.
Free answers stop at 500 results: a list that long is marked "partial".
Errors come back as plain text with HTTP 200, so the body is checked line by
line: only "host,address" lines count.
"""

import requests

from monomi.collectors.pacing import HACKERTARGET as PACER
from monomi.common import USER_AGENT, now_utc, subdomains_in

API_URL = "https://api.hackertarget.com/hostsearch/"
LABEL = "HackerTarget"
TIMEOUT = 30
MAX_WAIT = 2
FREE_CAP = 500
QUOTA_COOLDOWN = 6 * 3600   # its daily limit is used up: don't ask again for a while


def fetch_raw(domain: str, timeout: int = TIMEOUT) -> list[tuple[str, str]]:
    """[(hostname, address)] for the domain."""
    PACER.acquire(max_wait=MAX_WAIT)
    try:
        resp = requests.get(API_URL, params={"q": domain}, headers={"User-Agent": USER_AGENT},
                            timeout=timeout)
    except requests.RequestException as e:
        raise RuntimeError(f"{LABEL} request failed: {e}")
    if resp.status_code == 429:
        PACER.cool_down(60)
        raise RuntimeError(f"{LABEL} rate limit hit (2 requests a second). Try again later.")
    if resp.status_code != 200:
        raise RuntimeError(f"{LABEL} returned HTTP {resp.status_code}")
    text = resp.text.strip()
    if "api count exceeded" in text.lower():
        PACER.cool_down(QUOTA_COOLDOWN)
        raise RuntimeError(f"{LABEL}'s free daily limit (50 requests per IP) is used up. Try again tomorrow.")
    rows = []
    for line in text.splitlines():
        host, sep, address = line.strip().partition(",")
        if sep and host:
            rows.append((host.strip(), address.strip()))
    if not rows and text and "no records" not in text.lower():
        raise RuntimeError(f"{LABEL} answered: {text[:120]}")
    return rows


def collect(domain: str) -> dict:
    rows = fetch_raw(domain)
    subdomains = subdomains_in([h for h, _ in rows], domain)
    return {
        "source": "hackertarget",
        "collected_at": now_utc(),
        "domain": domain,
        "records_seen": len(rows),
        "subdomain_count": len(subdomains),
        "subdomains": subdomains,
        "partial": f"stopped at its free {FREE_CAP}-result limit" if len(rows) >= FREE_CAP else None,
    }
