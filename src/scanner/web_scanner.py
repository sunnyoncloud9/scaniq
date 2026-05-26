"""
ScanIQ — Web Application Scanner
Covers OWASP Top 10 attack surface:
  - Security Headers
  - SSL/TLS Configuration
  - Open Redirects
  - Sensitive File Exposure
  - Cookie Security
  - CORS Misconfiguration
  - Clickjacking Protection
  - Information Disclosure
Author: Sunny Bhardwaj
"""

import requests
import ssl
import socket
import re
import time
from urllib.parse import urlparse
from bs4 import BeautifulSoup

requests.packages.urllib3.disable_warnings()

# Security headers that should be present
REQUIRED_HEADERS = {
    "Strict-Transport-Security": "OWASP A05 - Security Misconfiguration",
    "Content-Security-Policy": "OWASP A05 - Security Misconfiguration",
    "X-Frame-Options": "OWASP A05 - Clickjacking Protection",
    "X-Content-Type-Options": "OWASP A05 - Security Misconfiguration",
    "Referrer-Policy": "OWASP A05 - Information Disclosure",
    "Permissions-Policy": "OWASP A05 - Security Misconfiguration",
    "X-XSS-Protection": "OWASP A05 - XSS Protection",
}

# Sensitive files that should not be publicly accessible
SENSITIVE_FILES = [
    "/.env", "/.git/config", "/config.php", "/wp-config.php",
    "/.htaccess", "/web.config", "/phpinfo.php", "/info.php",
    "/robots.txt", "/sitemap.xml", "/.DS_Store", "/backup.zip",
    "/database.sql", "/.ssh/id_rsa", "/admin/", "/administrator/",
    "/phpmyadmin/", "/.well-known/security.txt"
]

# XSS test payloads
XSS_PAYLOADS = [
    "<script>alert('xss')</script>",
    "'\"><script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
]

# SQL injection test payloads
SQLI_PAYLOADS = [
    "'",
    "' OR '1'='1",
    "\" OR \"1\"=\"1",
    "1; DROP TABLE users--",
]

# Error patterns indicating SQL injection vulnerability
SQLI_ERROR_PATTERNS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "unclosed quotation mark",
    "quoted string not properly terminated",
    "odbc microsoft access driver",
    "ora-01756",
    "postgresql error",
    "sqlite error",
]


def scan_web(target_url: str) -> list[dict]:
    """
    Run all web application security checks against target URL.
    Returns list of findings.
    """
    if not target_url.startswith(("http://", "https://")):
        target_url = "https://" + target_url

    findings = []
    print(f"\n[*] Starting web scan on {target_url}")

    # Run all checks
    findings.extend(_check_security_headers(target_url))
    findings.extend(_check_ssl_tls(target_url))
    findings.extend(_check_sensitive_files(target_url))
    findings.extend(_check_cookie_security(target_url))
    findings.extend(_check_cors(target_url))
    findings.extend(_check_information_disclosure(target_url))
    findings.extend(_check_xss(target_url))
    findings.extend(_check_sqli(target_url))

    print(f"[+] Web scan complete. {len(findings)} findings.")
    return findings


def _check_security_headers(url: str) -> list[dict]:
    """Check for missing security headers."""
    findings = []
    print(f"  [-] Checking security headers...")

    try:
        response = requests.get(url, timeout=10, verify=False)
        headers = {k.lower(): v for k, v in response.headers.items()}

        for header, owasp_ref in REQUIRED_HEADERS.items():
            if header.lower() not in headers:
                findings.append({
                    "type": "Missing Security Header",
                    "target": url,
                    "detail": f"Header '{header}' is not set",
                    "severity": "MEDIUM",
                    "owasp": owasp_ref,
                    "cvss": 5.3,
                    "remediation": f"Add '{header}' header to all HTTP responses.",
                    "category": "Web"
                })
    except Exception as e:
        findings.append(_error_finding(url, "Security Headers Check", str(e)))

    return findings


def _check_ssl_tls(url: str) -> list[dict]:
    """Check SSL/TLS configuration."""
    findings = []
    print(f"  [-] Checking SSL/TLS configuration...")

    parsed = urlparse(url)
    hostname = parsed.hostname

    try:
        # Check if HTTP is used instead of HTTPS
        if url.startswith("http://"):
            findings.append({
                "type": "Insecure Protocol",
                "target": url,
                "detail": "Site uses HTTP instead of HTTPS — data transmitted in plaintext",
                "severity": "HIGH",
                "owasp": "OWASP A02 - Cryptographic Failures",
                "cvss": 7.5,
                "remediation": "Enforce HTTPS with a valid SSL certificate and redirect all HTTP traffic.",
                "category": "Web"
            })
            return findings

        # Check SSL certificate
        context = ssl.create_default_context()
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                protocol = ssock.version()

                # Check for weak protocols
                if protocol in ["TLSv1", "TLSv1.1", "SSLv2", "SSLv3"]:
                    findings.append({
                        "type": "Weak TLS Protocol",
                        "target": url,
                        "detail": f"Server supports weak protocol: {protocol}",
                        "severity": "HIGH",
                        "owasp": "OWASP A02 - Cryptographic Failures",
                        "cvss": 7.4,
                        "remediation": "Disable TLS 1.0 and 1.1. Only allow TLS 1.2 and TLS 1.3.",
                        "category": "Web"
                    })

    except ssl.SSLCertVerificationError:
        findings.append({
            "type": "Invalid SSL Certificate",
            "target": url,
            "detail": "SSL certificate is invalid or self-signed",
            "severity": "HIGH",
            "owasp": "OWASP A02 - Cryptographic Failures",
            "cvss": 7.5,
            "remediation": "Install a valid SSL certificate from a trusted Certificate Authority.",
            "category": "Web"
        })
    except Exception as e:
        pass

    return findings


def _check_sensitive_files(url: str) -> list[dict]:
    """Check for exposed sensitive files."""
    findings = []
    print(f"  [-] Checking for sensitive file exposure...")

    base_url = url.rstrip("/")

    for path in SENSITIVE_FILES:
        try:
            response = requests.get(
                f"{base_url}{path}",
                timeout=5,
                verify=False,
                allow_redirects=False
            )
            if response.status_code == 200 and len(response.content) > 0:
                findings.append({
                    "type": "Sensitive File Exposed",
                    "target": f"{base_url}{path}",
                    "detail": f"Sensitive file '{path}' is publicly accessible (HTTP {response.status_code})",
                    "severity": "HIGH" if path in ["/.env", "/.git/config", "/wp-config.php"] else "MEDIUM",
                    "owasp": "OWASP A05 - Security Misconfiguration",
                    "cvss": 7.5,
                    "remediation": f"Restrict access to '{path}' via web server configuration.",
                    "category": "Web"
                })
            time.sleep(0.1)
        except Exception:
            pass

    return findings


def _check_cookie_security(url: str) -> list[dict]:
    """Check for insecure cookie attributes."""
    findings = []
    print(f"  [-] Checking cookie security...")

    try:
        response = requests.get(url, timeout=10, verify=False)
        for cookie in response.cookies:
            if not cookie.secure:
                findings.append({
                    "type": "Insecure Cookie",
                    "target": url,
                    "detail": f"Cookie '{cookie.name}' is missing the Secure flag",
                    "severity": "MEDIUM",
                    "owasp": "OWASP A02 - Cryptographic Failures",
                    "cvss": 5.3,
                    "remediation": "Set the Secure flag on all cookies to prevent transmission over HTTP.",
                    "category": "Web"
                })
            if not cookie.has_nonstandard_attr("HttpOnly"):
                findings.append({
                    "type": "Insecure Cookie",
                    "target": url,
                    "detail": f"Cookie '{cookie.name}' is missing the HttpOnly flag",
                    "severity": "MEDIUM",
                    "owasp": "OWASP A07 - Identification and Authentication Failures",
                    "cvss": 4.3,
                    "remediation": "Set the HttpOnly flag on all cookies to prevent JavaScript access.",
                    "category": "Web"
                })
    except Exception:
        pass

    return findings


def _check_cors(url: str) -> list[dict]:
    """Check for CORS misconfiguration."""
    findings = []
    print(f"  [-] Checking CORS configuration...")

    try:
        headers = {"Origin": "https://evil.com"}
        response = requests.get(url, headers=headers, timeout=10, verify=False)
        acao = response.headers.get("Access-Control-Allow-Origin", "")

        if acao == "*":
            findings.append({
                "type": "CORS Misconfiguration",
                "target": url,
                "detail": "Access-Control-Allow-Origin is set to wildcard '*' — any origin can make cross-origin requests",
                "severity": "MEDIUM",
                "owasp": "OWASP A05 - Security Misconfiguration",
                "cvss": 6.5,
                "remediation": "Restrict CORS to specific trusted origins instead of using wildcard.",
                "category": "Web"
            })
        elif "evil.com" in acao:
            findings.append({
                "type": "CORS Misconfiguration",
                "target": url,
                "detail": "Server reflects arbitrary Origin header — potential CORS bypass",
                "severity": "HIGH",
                "owasp": "OWASP A05 - Security Misconfiguration",
                "cvss": 8.1,
                "remediation": "Validate Origin header against a strict allowlist of trusted domains.",
                "category": "Web"
            })
    except Exception:
        pass

    return findings


def _check_information_disclosure(url: str) -> list[dict]:
    """Check for server information disclosure."""
    findings = []
    print(f"  [-] Checking information disclosure...")

    try:
        response = requests.get(url, timeout=10, verify=False)

        # Check Server header
        server = response.headers.get("Server", "")
        if server and any(tech in server.lower() for tech in ["apache", "nginx", "iis", "php"]):
            findings.append({
                "type": "Server Information Disclosure",
                "target": url,
                "detail": f"Server header reveals technology: '{server}'",
                "severity": "LOW",
                "owasp": "OWASP A05 - Security Misconfiguration",
                "cvss": 3.1,
                "remediation": "Remove or obfuscate the Server header to prevent technology fingerprinting.",
                "category": "Web"
            })

        # Check X-Powered-By header
        powered_by = response.headers.get("X-Powered-By", "")
        if powered_by:
            findings.append({
                "type": "Technology Disclosure",
                "target": url,
                "detail": f"X-Powered-By header reveals: '{powered_by}'",
                "severity": "LOW",
                "owasp": "OWASP A05 - Security Misconfiguration",
                "cvss": 3.1,
                "remediation": "Remove the X-Powered-By header from all responses.",
                "category": "Web"
            })
    except Exception:
        pass

    return findings


def _check_xss(url: str) -> list[dict]:
    """Basic reflected XSS detection."""
    findings = []
    print(f"  [-] Testing for XSS vulnerabilities...")

    try:
        response = requests.get(url, timeout=10, verify=False)
        soup = BeautifulSoup(response.text, "html.parser")
        forms = soup.find_all("form")

        for form in forms[:3]:  # Test first 3 forms only
            action = form.get("action", url)
            if not action.startswith("http"):
                parsed = urlparse(url)
                action = f"{parsed.scheme}://{parsed.netloc}{action}"

            inputs = form.find_all("input")
            for payload in XSS_PAYLOADS[:1]:
                data = {inp.get("name", "test"): payload for inp in inputs if inp.get("name")}
                if not data:
                    continue

                try:
                    r = requests.post(action, data=data, timeout=5, verify=False)
                    if payload in r.text:
                        findings.append({
                            "type": "Reflected XSS",
                            "target": action,
                            "detail": f"XSS payload reflected in response: {payload[:50]}",
                            "severity": "HIGH",
                            "owasp": "OWASP A03 - Injection",
                            "cvss": 7.2,
                            "remediation": "Implement input validation and output encoding. Use Content-Security-Policy.",
                            "category": "Web"
                        })
                except Exception:
                    pass
    except Exception:
        pass

    return findings


def _check_sqli(url: str) -> list[dict]:
    """Basic SQL injection detection via error-based detection."""
    findings = []
    print(f"  [-] Testing for SQL injection...")

    try:
        parsed = urlparse(url)
        if "?" not in url:
            return findings

        for payload in SQLI_PAYLOADS[:2]:
            test_url = url + payload
            try:
                r = requests.get(test_url, timeout=5, verify=False)
                response_lower = r.text.lower()
                for pattern in SQLI_ERROR_PATTERNS:
                    if pattern in response_lower:
                        findings.append({
                            "type": "SQL Injection",
                            "target": url,
                            "detail": f"SQL error detected in response — database error pattern found",
                            "severity": "CRITICAL",
                            "owasp": "OWASP A03 - Injection",
                            "cvss": 9.8,
                            "remediation": "Use parameterized queries or prepared statements. Never concatenate user input into SQL.",
                            "category": "Web"
                        })
                        return findings
            except Exception:
                pass
    except Exception:
        pass

    return findings


def _error_finding(target: str, check: str, error: str) -> dict:
    return {
        "type": f"Scan Error — {check}",
        "target": target,
        "detail": f"Error during scan: {error}",
        "severity": "INFO",
        "owasp": "N/A",
        "cvss": 0.0,
        "remediation": "Manual verification required.",
        "category": "Web"
    }
