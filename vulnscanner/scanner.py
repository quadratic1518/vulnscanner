"""
Scan engine: wraps Nmap (via python-nmap) to do host discovery, port
scanning, and service/version detection. This module never contacts
anything other than the target the caller supplies.

Requires the `nmap` binary to be installed and on PATH.
"""

from __future__ import annotations
from dataclasses import dataclass, field
import shutil

try:
    import nmap
except ImportError as exc:  # pragma: no cover
    raise ImportError(
        "python-nmap is required. Install with: pip install python-nmap"
    ) from exc


class NmapNotFoundError(RuntimeError):
    pass


@dataclass
class ServiceResult:
    host: str
    port: int
    protocol: str          # tcp / udp
    state: str              # open / closed / filtered
    service: str             # e.g. "ssh", "http"
    product: str = ""         # e.g. "OpenSSH"
    version: str = ""          # e.g. "8.9p1"
    extrainfo: str = ""

    @property
    def cpe_hint(self) -> str:
        """Best-effort search string for CVE lookups (product + version)."""
        parts = [p for p in (self.product, self.version) if p]
        return " ".join(parts) if parts else self.service


@dataclass
class ScanReport:
    target: str
    hosts_up: list[str] = field(default_factory=list)
    services: list[ServiceResult] = field(default_factory=list)


class VulnerabilityScanner:
    """
    Thin, safe wrapper around python-nmap's PortScanner.

    Usage:
        scanner = VulnerabilityScanner()
        report = scanner.scan("192.168.1.10", ports="1-1024", arguments="-sV")
    """

    def __init__(self):
        if shutil.which("nmap") is None:
            raise NmapNotFoundError(
                "The 'nmap' binary was not found on PATH. Install it first "
                "(e.g. `apt-get install nmap` / `brew install nmap`)."
            )
        self._scanner = nmap.PortScanner()

    def scan(
        self,
        target: str,
        ports: str = "1-1024",
        arguments: str = "-sV",
    ) -> ScanReport:
        """
        Run an Nmap scan against `target`.

        target: IP, hostname, or CIDR range (e.g. "192.168.1.0/24")
        ports: Nmap port spec (e.g. "22,80,443" or "1-65535")
        arguments: raw nmap flags. Defaults to -sV (service/version detection).
                   Note: SYN scans (-sS) require root privileges.
        """
        self._scanner.scan(hosts=target, ports=ports, arguments=arguments)

        report = ScanReport(target=target)
        for host in self._scanner.all_hosts():
            host_data = self._scanner[host]
            if host_data.state() != "up":
                continue
            report.hosts_up.append(host)

            for proto in host_data.all_protocols():
                port_dict = host_data[proto]
                for port, pdata in port_dict.items():
                    if pdata.get("state") != "open":
                        continue
                    report.services.append(
                        ServiceResult(
                            host=host,
                            port=int(port),
                            protocol=proto,
                            state=pdata.get("state", ""),
                            service=pdata.get("name", "unknown"),
                            product=pdata.get("product", ""),
                            version=pdata.get("version", ""),
                            extrainfo=pdata.get("extrainfo", ""),
                        )
                    )
        return report
