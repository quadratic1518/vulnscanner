"""
Static remediation guidance. Each finding gets matched to one or more
remediation steps by simple keyword rules against its service/vulnerability
text. This keeps the tool useful even when a CVE has no NVD-provided fix
guidance (the NVD API returns references, not prescriptive steps).
"""

from __future__ import annotations
from dataclasses import dataclass

# The five generic steps shown on the infographic - always included as a
# baseline checklist alongside anything more specific.
GENERIC_STEPS = [
    "Update and patch affected software",
    "Disable or remove unnecessary services",
    "Enforce strong authentication and access control",
    "Reconfigure insecure settings",
    "Re-scan after remediation to verify fixes",
]

# (keyword, specific remediation) - checked case-insensitively against the
# service name + vulnerability summary.
_RULES: list[tuple[str, str]] = [
    ("ssh", "Disable weak host keys/ciphers; enforce SSH protocol 2, key-based auth, and rotate host keys."),
    ("ftp", "Disable anonymous FTP and plaintext FTP; migrate to SFTP/FTPS."),
    ("telnet", "Disable Telnet entirely; replace with SSH."),
    ("smb", "Disable SMBv1, require SMB signing, and restrict SMB exposure to trusted networks only."),
    ("rdp", "Restrict RDP to a VPN/bastion, enable Network Level Authentication, and enforce account lockout."),
    ("http", "Disable weak TLS versions (SSLv3/TLS 1.0/1.1), enforce HTTPS, and apply security headers."),
    ("tls", "Disable TLS 1.0/1.1 and weak cipher suites; enforce TLS 1.2+ with strong ciphers."),
    ("ssl", "Disable SSLv2/SSLv3 and weak cipher suites; enforce TLS 1.2+."),
    ("mysql", "Remove default/blank credentials, bind to localhost or a private network, and enforce strong auth."),
    ("sql", "Remove default/blank credentials and restrict database network exposure."),
    ("default credential", "Change all default credentials immediately and enforce a strong password policy."),
    ("apache", "Upgrade to the latest stable Apache HTTPD release and remove unused modules."),
    ("nginx", "Upgrade to the latest stable Nginx release and review server config for information disclosure."),
    ("openssh", "Upgrade OpenSSH to the latest version to address known CVEs."),
    ("dns", "Restrict zone transfers, disable recursion for external clients, and patch the DNS service."),
    ("snmp", "Disable SNMP v1/v2c or change default community strings; migrate to SNMPv3."),
]


@dataclass
class RemediationPlan:
    specific_steps: list[str]
    generic_steps: list[str]

    def all_steps(self) -> list[str]:
        # Specific guidance first, then the generic checklist, de-duplicated.
        seen = set()
        ordered = []
        for step in [*self.specific_steps, *self.generic_steps]:
            if step not in seen:
                seen.add(step)
                ordered.append(step)
        return ordered


def get_remediation(service: str, vulnerability_text: str) -> RemediationPlan:
    haystack = f"{service} {vulnerability_text}".lower()
    specific = [msg for kw, msg in _RULES if kw in haystack]
    return RemediationPlan(specific_steps=specific, generic_steps=GENERIC_STEPS)
