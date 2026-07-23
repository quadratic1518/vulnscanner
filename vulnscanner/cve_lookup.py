"""
NVD (National Vulnerability Database) API client.

Docs: https://nvd.nist.gov/developers/vulnerabilities
Endpoint: https://services.nvd.nist.gov/rest/json/cves/2.0

Free tier: unauthenticated requests are rate-limited (~5 requests / 30s).
Pass an api_key (free, from https://nvd.nist.gov/developers/request-an-api-key)
to raise that to ~50 requests / 30s.
"""

from __future__ import annotations
from dataclasses import dataclass, field
import time
import requests

NVD_BASE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"


@dataclass
class CVEMatch:
    cve_id: str
    description: str
    cvss_score: float | None
    cvss_vector: str
    published: str
    references: list[str] = field(default_factory=list)


class NVDClient:
    def __init__(self, api_key: str | None = None, timeout: int = 15):
        self.api_key = api_key
        self.timeout = timeout
        # Be polite to the public API: without a key, NVD asks for >=6s
        # between requests; with a key, ~0.6s is fine.
        self._min_interval = 0.7 if api_key else 6.5
        self._last_request_ts = 0.0

    def _headers(self) -> dict:
        headers = {"Accept": "application/json"}
        if self.api_key:
            headers["apiKey"] = self.api_key
        return headers

    def _throttle(self):
        elapsed = time.time() - self._last_request_ts
        if elapsed < self._min_interval:
            time.sleep(self._min_interval - elapsed)

    def search_by_keyword(self, keyword: str, results_per_page: int = 5) -> list[CVEMatch]:
        """
        Search NVD for CVEs matching a free-text keyword (e.g. "OpenSSH 8.9"
        or "Apache HTTP Server 2.4.49"). Returns the highest-relevance
        matches NVD provides, most recent first.
        """
        if not keyword.strip():
            return []

        self._throttle()
        params = {
            "keywordSearch": keyword,
            "resultsPerPage": results_per_page,
        }
        try:
            resp = requests.get(
                NVD_BASE_URL,
                params=params,
                headers=self._headers(),
                timeout=self.timeout,
            )
            self._last_request_ts = time.time()
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            raise NVDRequestError(f"NVD API request failed: {exc}") from exc

        return [self._parse_vulnerability(v) for v in data.get("vulnerabilities", [])]

    def get_by_id(self, cve_id: str) -> CVEMatch | None:
        """Fetch a single CVE record by ID (e.g. 'CVE-2021-41773')."""
        self._throttle()
        params = {"cveId": cve_id}
        try:
            resp = requests.get(
                NVD_BASE_URL,
                params=params,
                headers=self._headers(),
                timeout=self.timeout,
            )
            self._last_request_ts = time.time()
            resp.raise_for_status()
            data = resp.json()
        except requests.RequestException as exc:
            raise NVDRequestError(f"NVD API request failed: {exc}") from exc

        vulns = data.get("vulnerabilities", [])
        return self._parse_vulnerability(vulns[0]) if vulns else None

    @staticmethod
    def _parse_vulnerability(entry: dict) -> CVEMatch:
        cve = entry.get("cve", {})
        cve_id = cve.get("id", "UNKNOWN")

        descriptions = cve.get("descriptions", [])
        description = next(
            (d["value"] for d in descriptions if d.get("lang") == "en"),
            descriptions[0]["value"] if descriptions else "",
        )

        cvss_score, cvss_vector = NVDClient._extract_cvss(cve.get("metrics", {}))

        references = [r.get("url", "") for r in cve.get("references", [])]

        return CVEMatch(
            cve_id=cve_id,
            description=description,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            published=cve.get("published", ""),
            references=references,
        )

    @staticmethod
    def _extract_cvss(metrics: dict) -> tuple[float | None, str]:
        # Prefer the newest CVSS version available: v3.1 > v3.0 > v2.
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            entries = metrics.get(key)
            if entries:
                cvss_data = entries[0].get("cvssData", {})
                return cvss_data.get("baseScore"), cvss_data.get("vectorString", "")
        return None, ""


class NVDRequestError(RuntimeError):
    pass
