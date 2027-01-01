"""Small HTTP helper with retries, so a flaky feed does not break a sync."""
import time

import requests

USER_AGENT = "vuln-intel-tracker/1.0 (+https://github.com/AbirMajumder25/vuln-intel-tracker)"


def get_json(url, params=None, headers=None, retries=3, backoff=6.0, timeout=60):
    headers = {"User-Agent": USER_AGENT, **(headers or {})}
    for attempt in range(1, retries + 1):
        try:
            resp = requests.get(url, params=params, headers=headers, timeout=timeout)
            if resp.status_code in (403, 429, 502, 503) and attempt < retries:
                time.sleep(backoff * attempt)   # rate limited or busy: wait and retry
                continue
            resp.raise_for_status()
            return resp.json()
        except requests.RequestException:
            if attempt == retries:
                raise
            time.sleep(backoff * attempt)
