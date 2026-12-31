"""Fetch advisories from OSV and the CISA Known Exploited Vulnerabilities list."""

from __future__ import annotations

import json
import urllib.request
from typing import Any

OSV_QUERY = "https://api.osv.dev/v1/query"
KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json"


def _request(url: str, payload: dict[str, Any] | None = None) -> Any:
    body = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request(url, data=body, headers={"User-Agent": "supplygraph"})
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def advisories(purl: str, version: str) -> list[dict[str, Any]]:
    query: dict[str, Any] = {"package": {"purl": purl}}
    if "@" not in purl:
        query["version"] = version
    found: list[dict[str, Any]] = []
    while True:
        page = _request(OSV_QUERY, query)
        found.extend(page.get("vulns", []))
        if not page.get("next_page_token"):
            return found
        query["page_token"] = page["next_page_token"]


def known_exploited() -> list[str]:
    return [item["cveID"] for item in _request(KEV_URL)["vulnerabilities"]]


def fetch(queries: dict[str, str]) -> dict[str, Any]:
    """Return a snapshot: advisories per purl plus the KEV ids. `queries` maps purl to version."""
    return {
        "advisories": {purl: advisories(purl, version) for purl, version in queries.items()},
        "kev": known_exploited(),
    }
