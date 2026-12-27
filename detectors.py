"""Passive, evidence-based checks over responses already observed by OWASP ZAP.

No requests are sent by this module. Heuristic observations are labelled as review
items rather than confirmed vulnerabilities.
"""
from __future__ import annotations

import hashlib
import re
from html.parser import HTMLParser
from urllib.parse import urlparse


SECURITY_HEADERS = {
    "strict-transport-security": ("Missing HTTP Strict-Transport-Security", "Medium",
        "Enable HSTS for the HTTPS origin after confirming all subdomains support HTTPS."),
    "content-security-policy": ("Missing Content-Security-Policy", "Medium",
        "Deploy a restrictive Content Security Policy, starting with report-only mode."),
    "x-content-type-options": ("Missing X-Content-Type-Options", "Low",
        "Set X-Content-Type-Options: nosniff."),
    "referrer-policy": ("Missing Referrer-Policy", "Low",
        "Set an appropriate Referrer-Policy, such as strict-origin-when-cross-origin."),
    "permissions-policy": ("Missing Permissions-Policy", "Informational",
        "Define a Permissions-Policy that disables browser features the application does not need."),
}
FRAME_HEADERS = {"x-frame-options", "content-security-policy"}


def _header_map(raw: str) -> dict[str, str]:
    result = {}
    for line in (raw or "").splitlines():
        if ":" in line and not line.startswith((" ", "\t")):
            key, value = line.split(":", 1)
            result[key.strip().lower()] = value.strip()
    return result


class _FormParser(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.forms = []
        self.current = None

    def handle_starttag(self, tag, attrs):
        attrs = {k.lower(): (v or "") for k, v in attrs}
        if tag.lower() == "form":
            self.current = {"method": attrs.get("method", "get").lower(), "has_token": False}
            self.forms.append(self.current)
        elif tag.lower() == "input" and self.current:
            name = (attrs.get("name", "") + " " + attrs.get("id", "")).lower()
            if attrs.get("type", "").lower() == "hidden" and re.search(r"csrf|xsrf|request.?verification|authenticity", name):
                self.current["has_token"] = True

    def handle_endtag(self, tag):
        if tag.lower() == "form":
            self.current = None


def _finding(name, risk, confidence, url, evidence, solution, category, description):
    fingerprint = hashlib.sha256((category + "|" + urlparse(url).netloc + "|" + name).encode()).hexdigest()[:16]
    return {
        "name": name, "risk": risk, "confidence": confidence, "url": url,
        "method": "GET", "parameter": "", "evidence": evidence[:500],
        "description": description, "solution": solution, "category": category,
        "fingerprint": fingerprint, "source": "HNYISH passive response analysis",
        "verified": False,
    }


def analyze_observed_response(url: str, response_header: str, response_body: str = "") -> list[dict]:
    """Analyze one response already captured by ZAP; never sends network traffic."""
    headers = _header_map(response_header)
    findings = []
    content_type = headers.get("content-type", "").lower()

    for key, (name, risk, solution) in SECURITY_HEADERS.items():
        if key not in headers:
            findings.append(_finding(
                name, risk, "Medium", url, f"Response did not contain {key}.", solution,
                "Security configuration",
                "A defensive response header was absent from an observed response. Assess the application context before treating this as exploitable.",
            ))

    if "x-frame-options" not in headers and "content-security-policy" not in headers:
        findings.append(_finding(
            "No clickjacking protection observed", "Low", "Medium", url,
            "Neither X-Frame-Options nor Content-Security-Policy was present.",
            "Use CSP frame-ancestors and/or X-Frame-Options to control framing.",
            "Security configuration",
            "The response did not expose a recognized framing restriction.",
        ))

    for line in (response_header or "").splitlines():
        if line.lower().startswith("set-cookie:"):
            cookie = line.split(":", 1)[1].strip()
            parts = cookie.split(";")
            cookie_name = parts[0].split("=", 1)[0].strip()[:80]
            attrs = {p.strip().split("=", 1)[0].lower() for p in parts[1:]}
            missing = [flag for flag in ("secure", "httponly", "samesite") if flag not in attrs]
            if missing:
                findings.append(_finding(
                    f"Cookie {cookie_name or '(unnamed)'} missing attributes", "Low", "Medium", url,
                    "Set-Cookie lacks: " + ", ".join(missing),
                    "Set Secure and HttpOnly where appropriate, and choose an explicit SameSite policy based on application flows.",
                    "Cookie security",
                    "Cookie attributes reduce exposure to transport interception and script access. Review whether each attribute is appropriate for this cookie.",
                ))

    if ("text/html" in content_type or "<form" in (response_body or "").lower()) and response_body:
        parser = _FormParser()
        try:
            parser.feed(response_body[:1_000_000])
        except Exception:
            parser.forms = []
        for index, form in enumerate(parser.forms, 1):
            if form["method"] == "post" and not form["has_token"]:
                findings.append(_finding(
                    f"POST form {index}: anti-CSRF token not observed", "Informational", "Low", url,
                    "A POST form was present, but no commonly named hidden anti-CSRF token was detected.",
                    "Confirm server-side CSRF protections. Use framework CSRF middleware and validate tokens or an equivalent robust defense.",
                    "CSRF review",
                    "This is a heuristic review signal only. SameSite cookies, custom token names, origin checks, or framework protections may already mitigate CSRF.",
                ))
    return findings


def normalize_findings(findings: list[dict]) -> list[dict]:
    """Deduplicate while retaining the strongest risk/confidence observation."""
    risk_order = {"High": 4, "Medium": 3, "Low": 2, "Informational": 1}
    confidence_order = {"High": 3, "Medium": 2, "Low": 1}
    by_key = {}
    for item in findings:
        key = item.get("fingerprint") or hashlib.sha256(
            (item.get("name", "") + "|" + item.get("url", "")).encode()
        ).hexdigest()[:16]
        current = by_key.get(key)
        if current is None or (
            risk_order.get(item.get("risk"), 0), confidence_order.get(item.get("confidence"), 0)
        ) > (
            risk_order.get(current.get("risk"), 0), confidence_order.get(current.get("confidence"), 0)
        ):
            by_key[key] = item
    return sorted(by_key.values(), key=lambda x: (
        -risk_order.get(x.get("risk"), 0), x.get("name", ""), x.get("url", "")
    ))


def risk_score(findings: list[dict]) -> int:
    """Transparent triage score (0-100), not CVSS and not a security grade."""
    weights = {"High": 25, "Medium": 12, "Low": 5, "Informational": 1}
    return min(100, sum(weights.get(f.get("risk"), 0) for f in findings))
