"""Network egress firewall, SSRF defense, and cloud metadata shield."""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from typing import List, Tuple
from urllib.parse import unquote, urlparse

from agent_sandbox_guard.types import (
    SandboxPolicy,
    SecurityViolation,
    ViolationSeverity,
)

# An IPv4 address in any spelling inet_aton accepts: 2852039166, 0xa9fea9fe,
# 0251.0376.0251.0376 or 127.1. HTTP clients such as curl accept them too.
_LEGACY_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]*|\d+)(?:\.(?:0x[0-9a-f]*|\d+)){0,3}$")
# A URL scheme whose host WHATWG URL parsers (browsers, Node fetch) read
# after any number of slashes, as in "http:/host" or "http:///host"; curl
# accepts one to three.
_SPECIAL_SCHEME_RE = re.compile(r"^\s*((?:https?|wss?|ftp):)/*", re.IGNORECASE)


def _normalize_host(hostname: str) -> str:
    """Return the canonical spelling of a host name or IP address.

    Decodes percent escapes, maps a non ASCII name to its IDNA (punycode)
    form, lowercases, drops a trailing dot and IPv6 brackets, rewrites
    numeric IPv4 spellings to dotted quads and IPv4 mapped IPv6 addresses
    to the IPv4 address, so every spelling of one host is judged the same
    way.
    """
    # curl and WHATWG URL parsers (browsers, Node fetch) decode percent
    # escapes in the host, so http://%31%32%37.0.0.1/ reaches 127.0.0.1.
    host = unquote(hostname).strip()
    if not host.isascii():
        # HTTP clients and getaddrinfo map fullwidth digits and letters and
        # ideographic full stops to ASCII before resolving, so 127.0.0.1
        # written in fullwidth digits reaches the loopback interface.
        try:
            host = host.encode("idna").decode("ascii")
        except UnicodeError:
            host = unicodedata.normalize("NFKC", host).replace("\u3002", ".")
    host = host.lower().rstrip(".")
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

        # Parse target as URL or raw host. A target without a scheme, such
        # as "169.254.169.254/latest" or "user@host:80", is read as the
        # authority of a URL, the way curl and wget read it.
        special = _SPECIAL_SCHEME_RE.match(target_url_or_host)
        if special:
            target = special.group(1) + "//" + target_url_or_host[special.end() :]
        else:
            target = target_url_or_host
        bare_ipv6 = "://" not in target and (
            not target.startswith("[") and target.count(":") > 1
        )
        if bare_ipv6:
            hostname = target
        else:
            url = target if "://" in target else "//" + target
            try:
                hostname = urlparse(url).hostname or ""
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

        if not hostname.strip():
            # Such as "file:///etc/passwd" or "http://:8080/": a destination
            # whose host cannot be read cannot be checked, so it is refused.
            violations.append(
                SecurityViolation(
                    category="MALFORMED_DESTINATION",
                    severity=ViolationSeverity.HIGH,
                    message=f"Destination '{target_url_or_host}' names no host that can be checked",
                    target=target_url_or_host,
                )
            )
            return False, violations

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

        # Read allowlist entries the way the host was read, so "Example.COM."
        # or "::ffff:127.0.0.1" names the same host as its canonical spelling.
        # An entry that is blank once normalized names no host and is skipped.
        allowed_hosts = [
            host
            for host in (_normalize_host(allowed).lstrip(".") for allowed in policy.allowed_domains)
            if host
        ]

        # 3. Private IP access check (unless localhost explicitly allowed)
        if cls.is_private_ip(hostname_lower):
            if "localhost" not in allowed_hosts and "127.0.0.1" not in allowed_hosts:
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
            for allowed_clean in allowed_hosts:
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
