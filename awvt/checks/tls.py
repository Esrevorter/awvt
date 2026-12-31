from __future__ import annotations

import asyncio
import socket
import ssl
import time
from urllib.parse import urlsplit

from ..models import Finding, Severity
from .base import Check, ScanContext, register


def _review(origin: str) -> list[tuple[str, Severity, str, str]]:
    parts = urlsplit(origin)
    host, port = parts.hostname, parts.port or 443
    results: list[tuple[str, Severity, str, str]] = []
    context = ssl.create_default_context()
    try:
        with socket.create_connection((host, port), timeout=5) as sock:
            with context.wrap_socket(sock, server_hostname=host) as tls:
                cert = tls.getpeercert()
                if cert and "notAfter" in cert:
                    days_left = (ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) / 86400
                    if days_left < 0:
                        results.append(("TLS certificate expired", Severity.HIGH,
                                        f"Certificate expired {-days_left:.0f} days ago.", "CWE-298"))
                    elif days_left < 30:
                        results.append(("TLS certificate expiring soon", Severity.LOW,
                                        f"Certificate expires in {days_left:.0f} days.", "CWE-298"))
                if tls.version() in ("TLSv1", "TLSv1.1"):
                    results.append(("Legacy TLS protocol negotiated", Severity.MEDIUM,
                                    f"Server negotiated {tls.version()}.", "CWE-326"))
    except ssl.SSLCertVerificationError as exc:
        results.append(("TLS certificate not trusted", Severity.MEDIUM,
                        f"Verification failed: {exc.verify_message}", "CWE-295"))
    except (OSError, ssl.SSLError):
        return results
    for version, name in ((ssl.TLSVersion.TLSv1, "TLSv1.0"), (ssl.TLSVersion.TLSv1_1, "TLSv1.1")):
        try:
            legacy = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            legacy.check_hostname = False
            legacy.verify_mode = ssl.CERT_NONE
            legacy.maximum_version = version
            with socket.create_connection((host, port), timeout=5) as sock:
                with legacy.wrap_socket(sock, server_hostname=host):
                    results.append((f"{name} supported", Severity.LOW,
                                    f"Server accepted a {name} handshake.", "CWE-326"))
        except (OSError, ssl.SSLError, ValueError):
            continue
    return results


@register
class TlsCheck(Check):
    id = "tls"
    title = "TLS configuration review"
    kind = "passive"
    min_profile = "passive"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for origin in origins:
            if not origin.startswith("https://"):
                continue
            for title, severity, detail, cwe in await asyncio.to_thread(_review, origin):
                findings.append(Finding(
                    check_id=self.id, title=title, severity=severity, url=origin,
                    detail=detail, cwe=cwe,
                    remediation="Use a trusted certificate, renew before expiry, and disable TLS 1.0/1.1.",
                ))
        return findings
