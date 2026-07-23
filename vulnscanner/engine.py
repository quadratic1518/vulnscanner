"""
Orchestration layer: runs a scan, enriches each open service with CVE data
from NVD, scores risk, and attaches remediation guidance - producing the
list of Finding objects that the CLI/GUI/report modules consume.
"""

from __future__ import annotations
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Callable

from .scanner import VulnerabilityScanner, ServiceResult
from .cve_lookup import NVDClient, CVEMatch, NVDRequestError
from .risk import Severity, score_to_severity, sort_key, summarize, RiskSummary
from .remediation import get_remediation, RemediationPlan


@dataclass
class Finding:
    host: str
    port: int
    protocol: str
    service: str
    product: str
    version: str
    severity: Severity
    vulnerability: str          # short description shown in the report table
    cve_id: str                  # "" if none matched
    cvss_score: float | None
    remediation: RemediationPlan

    @property
    def severity_label(self) -> str:
        return self.severity.value


@dataclass
class VulnScanResult:
    target: str
    started_at: str
    finished_at: str
    hosts_up: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    @property
    def summary(self) -> RiskSummary:
        return summarize(f.severity for f in self.findings)

    def sorted_findings(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: sort_key(f.severity))


ProgressCallback = Callable[[str], None]


def _default_progress(_msg: str) -> None:
    pass


def run_full_scan(
    target: str,
    ports: str = "1-1024",
    nmap_arguments: str = "-sV",
    nvd_api_key: str | None = None,
    lookup_cves: bool = True,
    on_progress: ProgressCallback = _default_progress,
) -> VulnScanResult:
    """
    Full pipeline: Nmap scan -> per-service NVD CVE lookup -> risk scoring
    -> remediation mapping. Mirrors the "Scan Workflow" in the infographic:
    Enter Target -> Configure Options -> Run Scan -> Analyze Results ->
    Identify Vulnerabilities -> Generate Report.
    """
    started_at = datetime.now(timezone.utc).isoformat()

    on_progress(f"Starting scan of {target} (ports={ports})...")
    scanner = VulnerabilityScanner()
    scan_report = scanner.scan(target, ports=ports, arguments=nmap_arguments)
    on_progress(f"Scan complete: {len(scan_report.hosts_up)} host(s) up, "
                f"{len(scan_report.services)} open port(s).")

    nvd_client = NVDClient(api_key=nvd_api_key) if lookup_cves else None
    findings: list[Finding] = []

    for svc in scan_report.services:
        cve_match: CVEMatch | None = None

        if nvd_client and svc.cpe_hint:
            on_progress(f"Looking up CVEs for {svc.host}:{svc.port} "
                        f"({svc.cpe_hint or svc.service})...")
            try:
                matches = nvd_client.search_by_keyword(svc.cpe_hint, results_per_page=1)
                cve_match = matches[0] if matches else None
            except NVDRequestError as exc:
                on_progress(f"  NVD lookup failed for {svc.host}:{svc.port}: {exc}")

        if cve_match:
            severity = score_to_severity(cve_match.cvss_score)
            vuln_text = cve_match.description[:160]
            cve_id = cve_match.cve_id
            cvss = cve_match.cvss_score
        else:
            # No CVE matched - still report the open service as an
            # informational finding so it shows up in the inventory.
            severity = Severity.INFO
            vuln_text = f"Open {svc.service} service detected (no CVE matched)"
            cve_id = ""
            cvss = None

        findings.append(
            Finding(
                host=svc.host,
                port=svc.port,
                protocol=svc.protocol,
                service=svc.service,
                product=svc.product,
                version=svc.version,
                severity=severity,
                vulnerability=vuln_text,
                cve_id=cve_id,
                cvss_score=cvss,
                remediation=get_remediation(svc.service, vuln_text),
            )
        )

    finished_at = datetime.now(timezone.utc).isoformat()
    on_progress("Scan pipeline finished.")

    return VulnScanResult(
        target=target,
        started_at=started_at,
        finished_at=finished_at,
        hosts_up=scan_report.hosts_up,
        findings=findings,
    )
