"""
AnubisDB collector (anubisdb.com), v1.32.

A free, open database of subdomains that recon tools submit to. One request
per scan, to their API, never to the target: 100% passive. From a real bug
bounty run where it found 3 live hosts no other source had (issue #35).

The API allows 60 requests per 10 seconds per IP. Its docs say the answer is
JSON without showing the shape, so a plain list of names and an object
holding one are both read; anything else is reported, never guessed at.
"""

import requests

from monomi.collectors.pacing import ANUBIS as PACER
from monomi.common import USER_AGENT, now_utc, subdomains_in

API_URL = "https://anubisdb.com/subdomains/{domain}"
LABEL = "AnubisDB"
TIMEOUT = 30
MAX_WAIT = 5


def fetch_raw(domain: str, timeout: int = TIMEOUT) -> list[str]:
    PACER.acquire(max_wait=MAX_WAIT)
    try:
        resp = requests.get(API_URL.format(domain=domain), headers={"User-Agent": USER_AGENT},
                            timeout=timeout)
    except requests.RequestException as e:
        raise RuntimeError(f"{LABEL} request failed: {e}")
    if resp.status_code == 404:
        return []            # nothing known about the domain
    if resp.status_code == 429:
        PACER.cool_down(60)
        raise RuntimeError(f"{LABEL} rate limit hit. Try again later.")
    if resp.status_code != 200:
        raise RuntimeError(f"{LABEL} returned HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError:
        raise RuntimeError(f"{LABEL} returned invalid JSON")
    if isinstance(body, dict):
        body = next((v for k, v in body.items() if k in ("subdomains", "results", "data")
                     and isinstance(v, list)), None)
    if not isinstance(body, list):
        raise RuntimeError(f"{LABEL} answered without a list of names")
    return [n for n in body if isinstance(n, str)]


def collect(domain: str) -> dict:
    names = fetch_raw(domain)
    subdomains = subdomains_in(names, domain)
    return {
        "source": "anubisdb",
        "collected_at": now_utc(),
        "domain": domain,
        "names_seen": len(names),
        "subdomain_count": len(subdomains),
        "subdomains": subdomains,
    }
