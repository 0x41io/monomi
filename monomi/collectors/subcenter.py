"""
Subdomain Center collector (api.subdomain.center, by A.R.P. Syndicate), v1.32.

A public subdomain database built from many sources. One request per scan,
to their API, never to the target: still 100% passive.

Without a key it answers with a random sample of up to 500 names, and says so
in its X-Truncated header. A sample changes from run to run, so a truncated
answer is marked "partial": history keeps last scan's hosts instead of marking
them gone, and it never replaces a complete saved copy. It's also marked
"sampled" (v1.32.2): incomplete by design, every time, not because something
went wrong, so a tool that warns about cut-short sources (s33k's coverage)
can say so without crying wolf on every big domain. A key (their paid
plans) in SUBDOMAIN_CENTER_API_KEY gets the whole list, page by page.
From a real bug bounty run where it found 12 live hosts no other source had
(issue #35).
"""

import os

import requests

from monomi.collectors.pacing import SUBDOMAIN_CENTER as PACER
from monomi.common import USER_AGENT, now_utc, subdomains_in

API_URL = "https://api.subdomain.center/"
KEY_VAR = "SUBDOMAIN_CENTER_API_KEY"
LABEL = "subdomain.center"
TIMEOUT = 30
MAX_WAIT = 15            # most seconds we'll wait for a pacing slot
SAMPLE = 500             # what a keyless answer holds at most
PAGE = 5000              # names per page with a key
MAX_PAGES = 10
DEFAULT_COOLDOWN = 120


def api_key() -> str | None:
    key = os.environ.get(KEY_VAR, "").strip()
    return key or None


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("1", "true", "yes")


def _get(domain: str, offset: int | None, timeout: int):
    PACER.acquire(max_wait=MAX_WAIT)  # raises Paced (a RuntimeError) when over the limit
    headers = {"User-Agent": USER_AGENT}
    params = {"domain": domain}
    key = api_key()
    if key:
        headers["X-API-Key"] = key
        params.update(limit=PAGE, offset=offset or 0)
    try:
        resp = requests.get(API_URL, params=params, headers=headers, timeout=timeout)
    except requests.RequestException as e:
        raise RuntimeError(f"{LABEL} request failed: {e}")
    if resp.status_code == 429:
        try:
            wait = float(resp.headers.get("Retry-After", ""))
        except ValueError:
            wait = DEFAULT_COOLDOWN
        PACER.cool_down(wait if wait > 0 else DEFAULT_COOLDOWN)
        raise RuntimeError(f"{LABEL} rate limit hit (5 requests a minute without a key). Try again later.")
    if resp.status_code == 401:
        raise RuntimeError(f"{LABEL} refused the key in {KEY_VAR} (HTTP 401)")
    if resp.status_code != 200:
        raise RuntimeError(f"{LABEL} returned HTTP {resp.status_code}")
    try:
        body = resp.json()
    except ValueError:
        raise RuntimeError(f"{LABEL} returned invalid JSON")
    if not isinstance(body, list):
        raise RuntimeError(f"{LABEL} answered without a list of names")
    return [n for n in body if isinstance(n, str)], resp.headers


def fetch_raw(domain: str, timeout: int = TIMEOUT) -> tuple[list[str], str | None, bool]:
    """(names, why the list is incomplete or None, whether it's the keyless sample)."""
    names, headers = _get(domain, None, timeout)
    if not api_key():
        if _truthy(headers.get("X-Truncated")) or len(names) >= SAMPLE:
            return names, f"returned a random sample of {len(names)} names (the keyless limit)", True
        return names, None, False
    pages = 1
    while _truthy(headers.get("X-Truncated")) and headers.get("X-Next-Offset"):
        if pages >= MAX_PAGES:
            return names, f"stopped after {MAX_PAGES} pages of {PAGE} names", False
        try:
            offset = int(headers["X-Next-Offset"])
        except ValueError:
            return names, "gave a next page Monomi couldn't read", False
        more, headers = _get(domain, offset, timeout)
        names += more
        pages += 1
    return names, None, False


def collect(domain: str) -> dict:
    names, partial, sampled = fetch_raw(domain)
    subdomains = subdomains_in(names, domain)
    return {
        "source": "subdomain.center",
        "collected_at": now_utc(),
        "domain": domain,
        "names_seen": len(names),
        "subdomain_count": len(subdomains),
        "subdomains": subdomains,
        "keyed": api_key() is not None,
        "partial": partial,
        "sampled": sampled,   # incomplete by design (keyless), not something going wrong
    }
