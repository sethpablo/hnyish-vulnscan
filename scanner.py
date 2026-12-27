import ipaddress
import os
import re
import secrets
import socket
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests

from detectors import analyze_observed_response, normalize_findings, risk_score


class ScanError(Exception):
    """Expected, user-safe scan failure."""


@dataclass(frozen=True)
class Target:
    host: str
    url: str


def make_verification_token() -> str:
    return secrets.token_hex(16)


def normalise_target(raw: str) -> Target:
    value = (raw or "").strip()
    if not value:
        raise ScanError("Enter a website URL.")
    parsed = urlparse(value if "://" in value else "https://" + value)
    host = (parsed.hostname or "").lower().rstrip(".")
    if parsed.scheme != "https":
        raise ScanError("Only HTTPS targets are supported.")
    if not host or parsed.username or parsed.password:
        raise ScanError("Enter a valid HTTPS URL without embedded credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScanError("Invalid port in target URL.") from exc
    if port not in (None, 443):
        raise ScanError("Only standard HTTPS port 443 is supported.")
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host:
        raise ScanError("Enter a valid public DNS hostname.")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ScanError("Local and internal hostnames are not allowed.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScanError("IP-address targets are not supported; use a verified DNS hostname.")
    if parsed.query or parsed.fragment:
        raise ScanError("Enter a site origin or path without query strings or fragments.")
    return Target(host=host, url=f"https://{host}{parsed.path or '/'}")


def check_public_dns(host: str) -> list[str]:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanError("The hostname could not be resolved through DNS.") from exc
    addresses = sorted({item[4][0] for item in records})
    if not addresses:
        raise ScanError("The hostname has no usable DNS address.")
    for address in addresses:
        if not ipaddress.ip_address(address).is_global:
            raise ScanError("The hostname resolves to a non-public IP address. Scan blocked.")
    return addresses


def verify_dns_txt(host: str, token: str) -> bool:
    try:
        response = requests.get(
            "https://dns.google/resolve",
            params={"name": f"_hnyish-verify.{host}", "type": "TXT"},
            timeout=10,
        )
        response.raise_for_status()
        answers = response.json().get("Answer", [])
    except (requests.RequestException, ValueError) as exc:
        raise ScanError("Could not check the DNS TXT record. Retry shortly.") from exc
    expected = f"hnyish-verification={token}"
    return any(
        answer.get("type") == 16 and expected in answer.get("data", "").replace('"', "")
        for answer in answers
    )


class ZapClient:
    def __init__(self):
        self.base_url = os.getenv("ZAP_API_URL", "http://zap:8080").rstrip("/")
        self.api_key = os.getenv("ZAP_API_KEY", "")
        self.timeout = int(os.getenv("SCAN_TIMEOUT_SECONDS", "600"))
        if not self.api_key:
            raise ScanError("ZAP_API_KEY is not configured. Create the .env file first.")

    def call(self, component: str, kind: str, operation: str, **params):
        endpoint = f"{self.base_url}/JSON/{component}/{kind}/{operation}/"
        try:
            response = requests.get(
                endpoint, params={"apikey": self.api_key, **params}, timeout=30
            )
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as exc:
            raise ScanError(
                "OWASP ZAP is unavailable or returned an invalid response. Check Docker logs."
            ) from exc
        if isinstance(payload, dict) and payload.get("code") not in (None, "OK"):
            raise ScanError(f"Scanner API error: {payload.get('message', 'unknown error')}")
        return payload

    def wait_for_spider(self, scan_id: str):
        started = time.monotonic()
        while time.monotonic() - started < self.timeout:
            status = self.call("spider", "view", "status", scanId=scan_id).get("status", "0")
            if str(status) == "100":
                return
            time.sleep(2)
        try:
            self.call("spider", "action", "stop", scanId=scan_id)
        finally:
            raise ScanError("The crawl reached its time limit and was stopped.")

    def wait_for_passive(self):
        started = time.monotonic()
        while time.monotonic() - started < self.timeout:
            remaining = self.call("pscan", "view", "recordsToScan").get("recordsToScan", "0")
            if int(remaining or 0) <= 0:
                return
            time.sleep(2)
        raise ScanError("Passive analysis did not finish before the time limit.")

    def baseline_scan(self, target: Target):
        addresses = check_public_dns(target.host)
        context_name = "hnyish-" + secrets.token_hex(6)
        self.call("core", "action", "newSession", name=context_name, overwrite="true")
        context = self.call("context", "action", "newContext", contextName=context_name)
        if not context.get("contextId"):
            raise ScanError("Could not create a scanner scope context.")
        scope_regex = r"^https://" + re.escape(target.host) + r"(?::443)?/.*$"
        self.call(
            "context", "action", "includeInContext",
            contextName=context_name, regex=scope_regex
        )
        self.call(
            "spider", "action", "scan", url=target.url, contextName=context_name,
            maxChildren="200", recurse="true", subtreeOnly="true"
        )
        scans = self.call("spider", "view", "scans").get("scans", [])
        if not scans or not scans[-1].get("id"):
            raise ScanError("The scanner did not return a valid crawl job.")
        self.wait_for_spider(str(scans[-1]["id"]))
        self.wait_for_passive()

        urls = self.call("core", "view", "urls", baseurl=target.url).get("urls", [])
        alerts = self.call(
            "core", "view", "alerts", baseurl=target.url, start="0", count="500"
        ).get("alerts", [])
        findings = []
        for alert in alerts:
            risk = str(alert.get("risk", "0")).strip()
            findings.append({
                "name": alert.get("name", "Unnamed alert"),
                "risk": {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}.get(risk, "Informational"),
                "confidence": alert.get("confidence", "Unknown"),
                "url": alert.get("url", ""),
                "method": alert.get("method", ""),
                "parameter": alert.get("param", ""),
                "evidence": alert.get("evidence", ""),
                "description": alert.get("description", ""),
                "solution": alert.get("solution", ""),
                "reference": alert.get("reference", ""),
                "cwe_id": alert.get("cweid", ""),
                "wasc_id": alert.get("wascid", ""),
                "plugin_id": alert.get("pluginId", ""),
                "category": "OWASP ZAP passive alert",
                "verified": False,
            })

        # Analyze a bounded sample of responses already captured by ZAP.
        # This module sends no additional requests to the target.
        observed_messages = self.call(
            "core", "view", "messages", baseurl=target.url, start="0", count="200"
        ).get("messages", [])
        for message in observed_messages:
            response_header = message.get("responseHeader", "")
            response_body = message.get("responseBody", "")
            response_url = message.get("url", "")
            if response_url and response_header:
                findings.extend(
                    analyze_observed_response(response_url, response_header, response_body)
                )

        findings = normalize_findings(findings)
        now = datetime.now(timezone.utc).isoformat()
        return {
            "product": "HNYISH VULNSCAN",
            "version": "0.3.1",
            "engine": "OWASP ZAP spider + passive analysis + HNYISH response checks",
            "scan_type": "Passive baseline; active scan disabled",
            "target": target.url,
            "resolved_public_ips": addresses,
            "pages_discovered": len(urls),
            "responses_analyzed": len(observed_messages),
            "urls": urls[:500],
            "findings": findings,
            "risk_score": risk_score(findings),
            "verification_policy": "Passive evidence only; findings are not exploit-verified.",
            "started_at": now,
            "completed_at": now,
            "limitations": [
                "Passive baseline only; no active exploit testing was performed.",
                "No findings does not mean the application is secure.",
                "DNS preflight does not replace network-level egress restrictions.",
                "Only the exact verified hostname is included in the crawl context.",
                "Heuristic CSRF and header observations require manual validation.",
            ],
        }


def run_baseline_scan(host: str, progress_callback=None) -> dict:
    target = normalise_target("https://" + host)
    if progress_callback:
        progress_callback("Checking public DNS and scanner connectivity")
    client = ZapClient()
    if progress_callback:
        progress_callback("Crawling the verified hostname")
    return client.baseline_scan(target)
