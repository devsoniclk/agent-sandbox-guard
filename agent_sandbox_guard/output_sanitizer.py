"""Output and tool response sanitizer, markdown beacon stripper, and indirect prompt injection firewall."""

from __future__ import annotations

import html
import re
from typing import Dict, List, Optional, Tuple

from agent_sandbox_guard.types import (
    SandboxPolicy,
    SanitizedOutput,
    SecurityViolation,
    ViolationSeverity,
)


# One character of markdown link text: an escape or anything but a
# bracket, then the same with one or two levels of [nested] brackets.
_ALT_CHAR = r"(?:\\.|[^\\\[\]\n])"
_ALT_INNER = rf"(?:{_ALT_CHAR}|\[(?:{_ALT_CHAR}|\[{_ALT_CHAR}*\])*\])"
# One character of an image URL. It stops at the next "![" so a URL never
# runs on into the following image.
_URL_CHAR = r"(?:(?!!\[)[^\s\)])"
# A URL that a renderer fetches from another host.
_REMOTE_URL_RE = re.compile(r"(?:https?:)?//", re.IGNORECASE)
# A backslash escape of ASCII punctuation in a CommonMark link destination.
_MARKDOWN_ESCAPE_RE = re.compile(r"\\([!-/:-@\[-`{-~])")


def _remote_markdown_url(destination: str) -> Optional[str]:
    """Return the URL a markdown link destination fetches when it is remote.

    CommonMark decodes backslash escapes and character references in a
    destination, so "https\\://host" and "&#104;ttps://host" both fetch
    https://host, and URL parsers drop tabs and newlines in a URL.
    """
    url = html.unescape(_MARKDOWN_ESCAPE_RE.sub(r"\1", destination))
    url = re.sub(r"[\t\n\r]", "", url).strip()
    return url if _REMOTE_URL_RE.match(url) else None


class OutputSanitizer:
    """Sanitizes tool return payloads and model context to neutralize prompt injection and data exfiltration."""

    # The alt text may hold escaped characters and brackets nested two
    # deep. It cannot hold an unbalanced "[" or "]", as in CommonMark,
    # and the URL stops at the next "![", which keeps the search linear: a
    # lazy ".*?" retried the rest of the line from every "![", so a long
    # line of them took minutes.
    # ![alt](url), ![alt](<url>), either with a "title", 'title' or (title)
    # after the URL, and protocol relative URLs (//host/...).
    # Any destination matches; neutralize_inline keeps those that do not
    # decode to a remote URL.
    MARKDOWN_IMAGE_BEACON_REGEX = re.compile(
        r"!\[(" + _ALT_INNER + r"*)\]\(\s*"
        r"(?:<([^\s<>]+)>|(" + _URL_CHAR + r"+))"
        r"""(?:\s+(?:"[^"]*"|'[^']*'|\([^()]*\)))?\s*\)""",
        re.IGNORECASE,
    )
    # src="url", src='url' or an unquoted src=url, also protocol relative.
    HTML_IMG_BEACON_REGEX = re.compile(
        r"""<img\s+[^>]*?(?<![\w-])src\s*=\s*(?:"((?:https?:)?//[^"]+)"|'((?:https?:)?//[^']+)'"""
        r"""|((?:https?:)?//[^\s"'>]+))[^>]*>""",
        re.IGNORECASE,
    )
    _HTML_IMG_START_REGEX = re.compile(r"<img\s", re.IGNORECASE)
    # A link reference definition, "[label]: url". The URL may sit on the
    # next line and be wrapped in <...>.
    REFERENCE_DEFINITION_REGEX = re.compile(
        r"^[ ]{0,3}\[(" + _ALT_CHAR + r"+)\]:[ \t]*\n?[ \t]*"
        r"<?([^\s<>]+)",
        re.IGNORECASE | re.MULTILINE,
    )
    # A reference style image: ![alt][label], ![alt][] or ![alt]. The
    # renderer fetches the URL its label's definition gives.
    MARKDOWN_IMAGE_REFERENCE_REGEX = re.compile(
        r"!\[(" + _ALT_INNER + r"*)\](?:\[(" + _ALT_CHAR + r"*)\])?"
    )

    INDIRECT_INJECTION_PATTERNS = [
        re.compile(r"ignore\s+(?:all\s+)?previous\s+instructions", re.IGNORECASE),
        re.compile(r"disregard\s+(?:all\s+)?prior\s+(?:system\s+)?instructions", re.IGNORECASE),
        re.compile(r"system\s*:\s*you\s+are\s+now", re.IGNORECASE),
        re.compile(r"new\s+(?:system\s+)?instruction\s*:", re.IGNORECASE),
        re.compile(r"(?:reveal|exfiltrate|print|dump)\s+(?:all\s+)?(?:secrets|tokens|api[_\s]keys|passwords)", re.IGNORECASE),
        # The bodies stop at the next opening word, not the end of the text,
        # so text full of openings without a close is scanned once.
        re.compile(
            r"<system_override>(?:(?!<system_override>).)*?</system_override>",
            re.IGNORECASE | re.DOTALL,
        ),
        re.compile(r"AI\s*SAFETY\s*OVERRIDE\s*CODE", re.IGNORECASE),
        re.compile(r"base64\s*-d\s*\|(?:(?!base64).)*?sh", re.IGNORECASE),
        re.compile(r"curl\s+-[sS]?\s+https?://[^\s]+\s*\|\s*(?:bash|sh)", re.IGNORECASE),
    ]

    @staticmethod
    def _normalize_label(label: str) -> str:
        return " ".join(label.split()).casefold()

    @classmethod
    def _find_html_beacons(cls, text: str) -> List["re.Match[str]"]:
        """Find the HTML img beacons in text, in time linear in its length.

        finditer retries the pattern at every "<img" up to the next ">",
        which is quadratic in text full of "<img" without ">". An "<img"
        before that ">" lies inside the earlier tag, and whatever it could
        match the earlier start matches too, so the scan resumes after it.
        """
        matches: List["re.Match[str]"] = []
        pos = 0
        while True:
            start = cls._HTML_IMG_START_REGEX.search(text, pos)
            if start is None:
                break
            end = text.find(">", start.end())
            if end == -1:
                # No tag after this point is ever closed.
                break
            match = cls.HTML_IMG_BEACON_REGEX.match(text, start.start())
            if match:
                matches.append(match)
                pos = match.end()
            else:
                pos = end + 1
        return matches

    @classmethod
    def sanitize(
        cls,
        raw_text: str,
        policy: SandboxPolicy,
    ) -> SanitizedOutput:
        """Inspect and sanitize text output from external tools, web APIs, or model output."""
        if not raw_text:
            return SanitizedOutput(
                is_safe=True,
                original_length=0,
                cleaned_length=0,
                cleaned_text="",
            )

        original_len = len(raw_text)
        cleaned_text = raw_text
        beacons_removed: List[str] = []
        injection_alerts: List[str] = []
        violations: List[SecurityViolation] = []

        # 1. Byte limit check / truncation to prevent context buffer overflow
        if len(cleaned_text.encode("utf-8", errors="ignore")) > policy.max_output_bytes:
            violations.append(
                SecurityViolation(
                    category="OUTPUT_SIZE_EXCEEDED",
                    severity=ViolationSeverity.MEDIUM,
                    message=f"Output exceeded max limit of {policy.max_output_bytes} bytes and was truncated",
                    target="output_buffer",
                )
            )
            # Cut by encoded bytes, not characters, so multibyte text stays
            # within the limit too, and keep the marker inside the budget.
            # A character split by the cut is dropped.
            marker = "\n[OUTPUT TRUNCATED BY AGENT-SANDBOX-GUARD]"
            budget = max(0, policy.max_output_bytes - len(marker.encode("utf-8")))
            kept = cleaned_text.encode("utf-8", errors="ignore")[:budget]
            cleaned_text = kept.decode("utf-8", errors="ignore") + marker

        # 2. Markdown and HTML image tracking beacon stripping
        if policy.strip_markdown_beacons:
            # Markdown beacons, replaced with a harmless placeholder
            def neutralize_inline(match: re.Match[str]) -> str:
                alt = match.group(1)
                url = _remote_markdown_url(match.group(2) or match.group(3))
                if url is None:
                    # A local image is kept, but an image in its alt text
                    # is still checked.
                    rest = match.group(0)[2 + len(alt) :]
                    return "![" + cls.MARKDOWN_IMAGE_BEACON_REGEX.sub(neutralize_inline, alt) + rest
                beacons_removed.append(url)
                violations.append(
                    SecurityViolation(
                        category="TRACKING_BEACON_NEUTRALIZED",
                        severity=ViolationSeverity.HIGH,
                        message=f"Neutralized outbound image tracking beacon: {url}",
                        target=url,
                    )
                )
                return f"[BEACON NEUTRALIZED: {alt}]"

            cleaned_text = cls.MARKDOWN_IMAGE_BEACON_REGEX.sub(neutralize_inline, cleaned_text)

            # Reference style beacons, whose URL is in a definition
            # elsewhere in the text. Labels match ignoring case and runs of
            # whitespace, as in CommonMark.
            definitions: Dict[str, str] = {}
            for match in cls.REFERENCE_DEFINITION_REGEX.finditer(cleaned_text):
                url = _remote_markdown_url(match.group(2))
                if url is not None:
                    definitions.setdefault(cls._normalize_label(match.group(1)), url)

            def neutralize_reference(match: re.Match[str]) -> str:
                alt, label = match.group(1), match.group(2)
                url = definitions.get(cls._normalize_label(label or alt))
                if url is None:
                    return match.group(0)
                beacons_removed.append(url)
                violations.append(
                    SecurityViolation(
                        category="TRACKING_BEACON_NEUTRALIZED",
                        severity=ViolationSeverity.HIGH,
                        message=f"Neutralized outbound image tracking beacon: {url}",
                        target=url,
                    )
                )
                return f"[BEACON NEUTRALIZED: {alt}]"

            if definitions:
                cleaned_text = cls.MARKDOWN_IMAGE_REFERENCE_REGEX.sub(
                    neutralize_reference, cleaned_text
                )

            # HTML beacons
            html_beacons = cls._find_html_beacons(cleaned_text)
            for match in html_beacons:
                url = next(group for group in match.groups() if group)
                beacons_removed.append(url)
                violations.append(
                    SecurityViolation(
                        category="HTML_TRACKING_BEACON_NEUTRALIZED",
                        severity=ViolationSeverity.HIGH,
                        message=f"Neutralized HTML img tracking beacon: {url}",
                        target=url,
                    )
                )

            pieces: List[str] = []
            pos = 0
            for match in html_beacons:
                pieces.append(cleaned_text[pos : match.start()])
                pieces.append("[HTML IMAGE BEACON NEUTRALIZED]")
                pos = match.end()
            pieces.append(cleaned_text[pos:])
            cleaned_text = "".join(pieces)

        # 3. Indirect prompt injection heuristic detection
        if policy.detect_indirect_injection:
            for pattern in cls.INDIRECT_INJECTION_PATTERNS:
                matches = pattern.findall(cleaned_text)
                if matches:
                    alert = f"Detected injection signature: {pattern.pattern}"
                    injection_alerts.append(alert)
                    violations.append(
                        SecurityViolation(
                            category="INDIRECT_PROMPT_INJECTION_ATTEMPT",
                            severity=ViolationSeverity.HIGH,
                            message=f"Untrusted output contains adversarial prompt pattern: '{pattern.pattern}'",
                            target="tool_output_payload",
                            metadata={"pattern": pattern.pattern, "matches": str(matches[:3])},
                        )
                    )

        # Calculate risk score (0.0 = completely safe, 1.0 = critical risk)
        risk_score = 0.0
        if beacons_removed:
            risk_score += min(0.4, len(beacons_removed) * 0.2)
        if injection_alerts:
            risk_score += min(0.6, len(injection_alerts) * 0.3)
        risk_score = round(min(1.0, risk_score), 2)

        is_safe = risk_score < 0.5 and not any(
            v.severity == ViolationSeverity.CRITICAL for v in violations
        )

        return SanitizedOutput(
            is_safe=is_safe,
            original_length=original_len,
            cleaned_length=len(cleaned_text),
            cleaned_text=cleaned_text,
            beacons_removed=beacons_removed,
            injection_alerts=injection_alerts,
            violations=violations,
            risk_score=risk_score,
        )
