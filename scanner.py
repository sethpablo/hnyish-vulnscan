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
        raise ScanError("Only HTTPS targets are supported in this preview.")
    if not host or parsed.username or parsed.password:
        raise ScanError("Enter a valid HTTPS website URL without embedded credentials.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ScanError("Invalid port in target URL.") from exc
    if port not in (None, 443):
        raise ScanError("Only the standard HTTPS port (443) is supported.")
    if not re.fullmatch(r"[a-z0-9.-]+", host) or "." not in host:
        raise ScanError("Enter a valid public DNS hostname.")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise ScanError("Local and internal hostnames are not allowed.")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ScanError("IP-address targets are not supported. Use a verified DNS hostname.")
    path = parsed.path or "/"
    if parsed.query or parsed.fragment:
        raise ScanError("For this preview, enter the site origin or a path without query strings or fragments.")
    return Target(host=host, url=f"https://{host}{path}")


def check_public_dns(host: str) -> list[str]:
    try:
        records = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        raise ScanError("The hostname could not be resolved through DNS.") from exc
    addresses = sorted({item[4][0] for item in records})
    if not addresses:
        raise ScanError("The hostname has no usable DNS address.")
    for address in addresses:
        ip = ipaddress.ip_address(address)
        if not ip.is_global:
            raise ScanError("The hostname resolves to a non-public IP address. The scan was blocked.")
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
    except requests.RequestException as exc:
        raise ScanError("Could not check the DNS TXT record. Retry in a moment.") from exc
    expected = f"hnyish-verification={token}"
    for answer in answers:
        if answer.get("type") == 16 and expected in answer.get("data", "").replace('"', ""):
            return True
    return False


class ZapClient:
    def __init__(self):
        self.base_url = os.getenv("ZAP_API_URL", "http://zap:8080").rstrip("/")
        self.api_key = os.getenv("ZAP_API_KEY", "")
        self.timeout = int(os.getenv("SCAN_TIMEOUT_SECONDS", "600"))
        if not self.api_key:
            raise ScanError("ZAP_API_KEY is not configured. Copy .env.example to .env and set a strong key.")

    def call(self, component: str, kind: str, operation: str, **params):
        endpoint = f"{self.base_url}/JSON/{component}/{kind}/{operation}/"
        query = {"apikey": self.api_key, **params}
        try:
            response = requests.get(endpoint, params=query, timeout=20)
            response.raise_for_status()
            payload = response.json()
        except (requests.RequestException, ValueError) as exc:
            raise ScanError("The OWASP ZAP service is unavailable or returned an invalid response.") from exc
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
        # Recheck DNS immediately before delegating to the isolated scanner service.
        addresses = check_public_dns(target.host)
        context_name = "hnyish-" + secrets.token_hex(6)
        self.call("core", "action", "newSession", name=context_name, overwrite="true")
        context = self.call("context", "action", "newContext", contextName=context_name)
        if not context.get("contextId"):
            raise ScanError("Could not create a scanner scope context.")
        scope_regex = r"^https://" + re.escape(target.host) + r"(?::443)?/.*$"
        self.call("context", "action", "includeInContext", contextName=context_name, regex=scope_regex)
        self.call("spider", "action", "scan", url=target.url, contextName=context_name,
                  maxChildren="200", recurse="true", subtreeOnly="true")
        scan_id = self.call("spider", "view", "scans").get("scans", [])
        if not scan_id:
            raise ScanError("The scanner did not create a crawl job.")
        active_scan_id = str(scan_id[-1].get("id", ""))
        if not active_scan_id:
            raise ScanError("The scanner returned an invalid crawl job.")
        self.wait_for_spider(active_scan_id)
        self.wait_for_passive()
        urls_payload = self.call("core", "view", "urls", baseurl=target.url)
        urls = urls_payload.get("urls", [])
        alerts_payload = self.call("core", "view", "alerts", baseurl=target.url, start="0", count="500")
        alerts = alerts_payload.get("alerts", [])
        findings = []
        for alert in alerts:
            risk = (alert.get("risk") or "0").strip()
            risk_name = {"3": "High", "2": "Medium", "1": "Low", "0": "Informational"}.get(risk, "Informational")
            findings.append({
                "name": alert.get("name", "Unnamed alert"),
                "risk": risk_name,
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
            })
        return {
            "product": "HNYISH VULNSCAN",
            "version": "0.2.0",
            "engine": "OWASP ZAP — spider + passive analysis",
            "scan_type": "Safe baseline; active scan disabled",
            "target": target.url,
            "resolved_public_ips": addresses,
            "pages_discovered": len(urls),
            "responses_analyzed": len(observed_messages),
            "urls": urls[:500],
            "findings": findings,\n            "risk_score": risk_score(findings),\n            "verification_policy": "Passive evidence only; findings are not exploit-verified.",
            "started_at": datetime.now(timezone.utc).isoformat(),
            "completed_at": datetime.now(timezone.utc).isoformat(),
            "limitations": [
                "Passive baseline only; no active exploit testing was performed.",
                "No findings does not mean the application is secure.",
                "DNS preflight does not replace network-level egress restrictions.",
                "Only the exact verified hostname is included in the crawl context.",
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


def build_report(*args, **kwargs):
    # Reserved for the next reporting milestone.
    raise NotImplementedError
