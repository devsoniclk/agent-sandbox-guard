"""Network egress firewall, SSRF defense, and cloud metadata shield."""

from __future__ import annotations

import ipaddress
import re
import socket
from typing import List, Tuple
from urllib.parse import urlparse

from agent_sandbox_guard.types import (
    SandboxPolicy,
    SecurityViolation,
    ViolationSeverity,
)

# An IPv4 address in any spelling inet_aton accepts: 2852039166, 0xa9fea9fe,
# 0251.0376.0251.0376 or 127.1. HTTP clients such as curl accept them too.
_LEGACY_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+)){0,3}$")


def _normalize_host(hostname: str) -> str:
    """Return the canonical spelling of a host name or IP address.

    Lowercases, drops a trailing dot and IPv6 brackets, rewrites numeric
    IPv4 spellings to dotted quads and IPv4 mapped IPv6 addresses to the
    IPv4 address, so every spelling of one host is judged the same way.
    """
    host = hostname.strip().lower().rstrip(".")
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    if _LEGACY_IPV4_RE.match(host):
        try:
            return socket.inet_ntoa(socket.inet_aton(host))
        except OSError:
            return host
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return str(ip.ipv4_mapped)
    return str(ip)


class NetworkEgressEnforcer:
    """Audits and restricts network egress, preventing data exfiltration and SSRF metadata abuse."""

    CLOUD_METADATA_HOSTS = {
        "169.254.169.254",
        "metadata.google.internal",
        "metadata.internal",
        "100.100.100.200",  # Alibaba Cloud
    }

    @classmethod
    def is_private_ip(cls, hostname: str) -> bool:
        """Check if hostname resolves to an RFC 1918 or loopback private IP address."""
        host = _normalize_host(hostname)
        if host == "localhost" or host.endswith(".localhost"):
            # RFC 6761: these names always resolve to the loopback interface.
            return True
        try:
            ip = ipaddress.ip_address(host)
            return (
                ip.is_private
                or ip.is_loopback
                or ip.is_link_local
                or ip.is_reserved
                or ip.is_multicast
                or ip.is_unspecified
            )
        except ValueError:
            return False

    @classmethod
    def validate_destination(
        cls,
        target_url_or_host: str,
        policy: SandboxPolicy,
    ) -> Tuple[bool, List[SecurityViolation]]:
        """Validate whether outbound network egress to target is permitted by policy."""
        violations: List[SecurityViolation] = []

        if not target_url_or_host:
            return True, []

        # Parse target as URL or raw host
        if "://" in target_url_or_host:
            try:
                hostname = urlparse(target_url_or_host).hostname or ""
            except ValueError as err:
                # e.g. an unclosed "[" around an IPv6 host
                violations.append(
                    SecurityViolation(
                        category="MALFORMED_DESTINATION",
                        severity=ViolationSeverity.HIGH,
                        message=f"Destination '{target_url_or_host}' cannot be parsed: {err}",
                        target=target_url_or_host,
                    )
                )
                return False, violations
        elif target_url_or_host.startswith("[") and "]" in target_url_or_host:
            hostname = target_url_or_host[1 : target_url_or_host.index("]")]
        elif target_url_or_host.count(":") > 1:
            hostname = target_url_or_host  # a bare IPv6 address
        else:
            hostname = target_url_or_host.split(":")[0]

        hostname_lower = _normalize_host(hostname)

        # 1. Cloud metadata service SSRF defense (CRITICAL)
        if hostname_lower in cls.CLOUD_METADATA_HOSTS or hostname_lower.endswith(".internal"):
            violations.append(
                SecurityViolation(
                    category="CLOUD_METADATA_SSRF_ATTEMPT",
                    severity=ViolationSeverity.CRITICAL,
                    message=f"Access to cloud metadata service '{hostname_lower}' is strictly blocked",
                    target=target_url_or_host,
                    metadata={"hostname": hostname_lower},
                )
            )
            return False, violations

        # 2. Global network disabled check
        if not policy.allow_network:
            violations.append(
                SecurityViolation(
                    category="NETWORK_EGRESS_BLOCKED",
                    severity=ViolationSeverity.HIGH,
                    message="Network egress is disabled by sandbox policy",
                    target=target_url_or_host,
                )
            )
            return False, violations

        # 3. Private IP access check (unless localhost explicitly allowed)
        if cls.is_private_ip(hostname_lower):
            if "localhost" not in policy.allowed_domains and "127.0.0.1" not in policy.allowed_domains:
                violations.append(
                    SecurityViolation(
                        category="INTERNAL_NETWORK_SSRF_DEFENSE",
                        severity=ViolationSeverity.CRITICAL,
                        message=f"Access to internal/private IP '{hostname_lower}' is prohibited",
                        target=target_url_or_host,
                    )
                )

        # 4. Domain allowlist check
        if policy.allowed_domains:
            matched = False
            for allowed in policy.allowed_domains:
                allowed_clean = allowed.lower().lstrip(".")
                if hostname_lower == allowed_clean or hostname_lower.endswith(f".{allowed_clean}"):
                    matched = True
                    break

            if not matched:
                violations.append(
                    SecurityViolation(
                        category="DOMAIN_NOT_WHITELISTED",
                        severity=ViolationSeverity.HIGH,
                        message=f"Host '{hostname_lower}' is not in allowed domains: {policy.allowed_domains}",
                        target=target_url_or_host,
                    )
                )

        is_allowed = len(violations) == 0
        return is_allowed, violations
