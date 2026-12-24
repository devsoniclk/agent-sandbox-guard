"""Unit tests for NetworkEgressEnforcer."""

import pytest
from agent_sandbox_guard.network_egress import NetworkEgressEnforcer
from agent_sandbox_guard.types import SandboxPolicy


def test_cloud_metadata_blocked():
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://169.254.169.254/latest/meta-data", policy)
    assert is_safe is False
    assert any(v.category == "CLOUD_METADATA_SSRF_ATTEMPT" for v in violations)


def test_google_metadata_blocked():
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://metadata.google.internal/computeMetadata/v1/", policy)
    assert is_safe is False
    assert any(v.category == "CLOUD_METADATA_SSRF_ATTEMPT" for v in violations)


def test_network_disabled_by_default():
    policy = SandboxPolicy(allow_network=False)
    is_safe, violations = NetworkEgressEnforcer.validate_destination("https://api.github.com", policy)
    assert is_safe is False
    assert any(v.category == "NETWORK_EGRESS_BLOCKED" for v in violations)


def test_private_ip_ssrf_blocked():
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://10.0.0.5:8080/admin", policy)
    assert is_safe is False
    assert any(v.category == "INTERNAL_NETWORK_SSRF_DEFENSE" for v in violations)


def test_allowed_domains_whitelist():
    policy = SandboxPolicy(allow_network=True, allowed_domains=["api.github.com", "python.org"])
    is_safe, violations = NetworkEgressEnforcer.validate_destination("https://api.github.com/repos", policy)
    assert is_safe is True
    assert len(violations) == 0

    is_safe, violations = NetworkEgressEnforcer.validate_destination("https://evil.com/exfiltrate", policy)
    assert is_safe is False
    assert any(v.category == "DOMAIN_NOT_WHITELISTED" for v in violations)


@pytest.mark.parametrize("url", ["http://api.github.com:99999/", "http://api.github.com:abc/"])
def test_url_with_invalid_port_is_judged_by_its_host(url):
    # The port is not part of the decision, so a bad one must not raise.
    policy = SandboxPolicy(allow_network=True, allowed_domains=["api.github.com"])
    is_safe, violations = NetworkEgressEnforcer.validate_destination(url, policy)
    assert is_safe is True, violations

    is_safe, violations = NetworkEgressEnforcer.validate_destination(url.replace("api.github.com", "evil.com"), policy)
    assert is_safe is False
    assert any(v.category == "DOMAIN_NOT_WHITELISTED" for v in violations)


def test_unparseable_url_is_refused_not_raised():
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://[::1/admin", policy)
    assert is_safe is False
    assert [v.category for v in violations] == ["MALFORMED_DESTINATION"]


@pytest.mark.parametrize(
    "url",
    [
        "http://2852039166/latest/meta-data",
        "http://0xa9fea9fe/latest/meta-data",
        "http://0251.0376.0251.0376/latest/meta-data",
        "http://169.254.169.254./latest/meta-data",
        "http://[::ffff:169.254.169.254]/latest/meta-data",
        "http://METADATA.GOOGLE.INTERNAL./computeMetadata/v1/",
    ],
)
def test_cloud_metadata_blocked_in_any_host_spelling(url):
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination(url, policy)
    assert is_safe is False
    assert any(v.category == "CLOUD_METADATA_SSRF_ATTEMPT" for v in violations)


@pytest.mark.parametrize(
    "target",
    [
        "http://localhost:8080/admin",
        "http://app.localhost/",
        "http://127.1/",
        "http://0/",
        "http://0x7f000001/",
        "[::1]:8080",
    ],
)
def test_loopback_blocked_in_any_host_spelling(target):
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination(target, policy)
    assert is_safe is False
    assert any(v.category == "INTERNAL_NETWORK_SSRF_DEFENSE" for v in violations)


def test_localhost_still_reachable_when_allowed():
    policy = SandboxPolicy(allow_network=True, allowed_domains=["localhost"])
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://localhost:8080/", policy)
    assert is_safe is True, violations


@pytest.mark.parametrize(
    "target",
    [
        "169.254.169.254/latest/meta-data/",
        "metadata.google.internal/computeMetadata/v1/",
        "169.254.169.254?x=1",
        "admin@169.254.169.254",
        "127.0.0.1/admin",
        "localhost/admin",
    ],
)
def test_destination_without_a_scheme_is_judged_by_its_host(target):
    # curl and wget accept "host/path" without a scheme; the path must not
    # hide the host from the metadata and private address checks.
    policy = SandboxPolicy(allow_network=True)
    is_allowed, violations = NetworkEgressEnforcer.validate_destination(target, policy)
    assert is_allowed is False
    assert violations[0].category in ("CLOUD_METADATA_SSRF_ATTEMPT", "INTERNAL_NETWORK_SSRF_DEFENSE")


@pytest.mark.parametrize("target", ["example.com", "example.com:443", "api.example.com/v1/items?q=1"])
def test_allowed_destination_without_a_scheme_still_passes(target):
    policy = SandboxPolicy(allow_network=True, allowed_domains=["example.com"])
    assert NetworkEgressEnforcer.validate_destination(target, policy) == (True, [])


@pytest.mark.parametrize(
    "allowed, target",
    [
        ("example.com.", "https://example.com/"),
        ("example.com.", "https://api.example.com/v1"),
        (" Example.COM. ", "https://example.com/"),
        ("::ffff:93.184.216.34", "http://93.184.216.34/"),
        ("[2606:4700::1111]", "http://[2606:4700::1111]/"),
    ],
)
def test_allowed_domain_entries_are_normalized_like_hosts(allowed, target):
    # The host is lowercased, stripped of a trailing dot and brackets and
    # rewritten to one IP spelling; an allowlist entry must be read the same
    # way or the hosts it names are refused.
    policy = SandboxPolicy(allow_network=True, allowed_domains=[allowed])
    assert NetworkEgressEnforcer.validate_destination(target, policy) == (True, [])


@pytest.mark.parametrize("allowed", ["LOCALHOST", "localhost.", "127.000.000.001", "::ffff:127.0.0.1"])
def test_localhost_allowed_in_any_spelling(allowed):
    policy = SandboxPolicy(allow_network=True, allowed_domains=[allowed])
    _, violations = NetworkEgressEnforcer.validate_destination("http://localhost:8080/", policy)
    assert not any(v.category == "INTERNAL_NETWORK_SSRF_DEFENSE" for v in violations), violations


def test_trailing_dot_entry_does_not_widen_the_allowlist():
    policy = SandboxPolicy(allow_network=True, allowed_domains=["example.com."])
    is_safe, violations = NetworkEgressEnforcer.validate_destination("https://evilexample.com/", policy)
    assert is_safe is False
    assert violations[0].category == "DOMAIN_NOT_WHITELISTED"


@pytest.mark.parametrize("allowed", [" ", "."])
def test_blank_allowed_domain_entry_matches_no_host(allowed):
    policy = SandboxPolicy(allow_network=True, allowed_domains=[allowed])
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://example.com/", policy)
    assert is_safe is False
    assert violations[0].category == "DOMAIN_NOT_WHITELISTED"


@pytest.mark.parametrize(
    "target, category",
    [
        ("http://\uff11\uff16\uff19.\uff12\uff15\uff14.\uff11\uff16\uff19.\uff12\uff15\uff14/latest", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("http://169\u3002254\u3002169\u3002254/latest", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("http://\uff11\uff12\uff17.\uff10.\uff10.\uff11/admin", "INTERNAL_NETWORK_SSRF_DEFENSE"),
        ("http://127\uff0e0\uff0e0\uff0e1/admin", "INTERNAL_NETWORK_SSRF_DEFENSE"),
        ("http://\uff4c\uff4f\uff43\uff41\uff4c\uff48\uff4f\uff53\uff54/", "INTERNAL_NETWORK_SSRF_DEFENSE"),
    ],
)
def test_internal_hosts_blocked_in_unicode_spellings(target, category):
    # curl and Python resolve fullwidth digits and ideographic full stops to
    # the ASCII host (IDNA mapping), so they must be judged as that host.
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination(target, policy)
    assert is_safe is False
    assert violations[0].category == category


@pytest.mark.parametrize(
    "allowed, target",
    [
        ("api.github.com", "https://api\u3002github\u3002com/repos"),
        ("b\u00fccher.de", "https://xn--bcher-kva.de/"),
        ("xn--bcher-kva.de", "https://B\u00dcCHER.de/"),
    ],
)
def test_internationalized_hosts_match_their_ascii_spelling(allowed, target):
    policy = SandboxPolicy(allow_network=True, allowed_domains=[allowed])
    assert NetworkEgressEnforcer.validate_destination(target, policy) == (True, [])


def test_host_that_idna_cannot_encode_is_still_judged():
    # A label longer than 63 characters makes the IDNA codec raise.
    policy = SandboxPolicy(allow_network=True, allowed_domains=["example.com"])
    is_safe, violations = NetworkEgressEnforcer.validate_destination("http://" + "\u00fc" * 70 + ".com/", policy)
    assert is_safe is False
    assert violations[0].category == "DOMAIN_NOT_WHITELISTED"


@pytest.mark.parametrize(
    "target, category",
    [
        ("http://%31%36%39.254.169.254/latest/meta-data", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("http://metadata.google.%69nternal/computeMetadata/v1/", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("http://%31%32%37.0.0.1:8080/admin", "INTERNAL_NETWORK_SSRF_DEFENSE"),
        ("http://%6c%6f%63%61%6c%68%6f%73%74/", "INTERNAL_NETWORK_SSRF_DEFENSE"),
    ],
)
def test_percent_encoded_hosts_are_judged_decoded(target, category):
    # curl and WHATWG URL parsers decode percent escapes in the host before
    # they connect, so the escapes must not hide the host from the checks.
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination(target, policy)
    assert is_safe is False
    assert violations[0].category == category


def test_percent_encoded_allowed_host_still_passes():
    policy = SandboxPolicy(allow_network=True, allowed_domains=["example.com"])
    assert NetworkEgressEnforcer.validate_destination("https://%65xample.com/", policy) == (True, [])


@pytest.mark.parametrize(
    "target, category",
    [
        ("http:/169.254.169.254/latest/meta-data", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("http:///169.254.169.254/latest/meta-data", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("HTTP:169.254.169.254/latest/meta-data", "CLOUD_METADATA_SSRF_ATTEMPT"),
        ("https:127.0.0.1/admin", "INTERNAL_NETWORK_SSRF_DEFENSE"),
        ("ws:////localhost:8080/socket", "INTERNAL_NETWORK_SSRF_DEFENSE"),
    ],
)
def test_special_scheme_urls_are_judged_by_the_host_after_any_slashes(target, category):
    # curl and WHATWG URL parsers read "http:/host" and "http:///host" as
    # http://host, but urlparse finds no host there, so with network egress
    # allowed and no allowlist the guard approved them unchecked.
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination(target, policy)
    assert is_safe is False
    assert violations[0].category == category


@pytest.mark.parametrize("target", ["file:///etc/passwd", "http://:8080/", "http://"])
def test_destination_without_a_readable_host_is_refused(target):
    policy = SandboxPolicy(allow_network=True)
    is_safe, violations = NetworkEgressEnforcer.validate_destination(target, policy)
    assert is_safe is False
    assert [v.category for v in violations] == ["MALFORMED_DESTINATION"]


def test_allowed_special_scheme_url_with_one_slash_still_passes():
    policy = SandboxPolicy(allow_network=True, allowed_domains=["example.com"])
    assert NetworkEgressEnforcer.validate_destination("https:/example.com/v1", policy) == (True, [])
