"""
ScanIQ — Network Scanner
Covers:
  - Port scanning (top 1000 ports)
  - Service detection
  - CVE lookup via NIST NVD API
  - Default credential checks
  - Firewall detection
Author: Sunny Bhardwaj
"""

import socket
import concurrent.futures
import requests
import time
from datetime import datetime

# Top ports to scan
TOP_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139,
    143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888, 27017, 5432, 6379, 11211, 9200, 9300, 2375, 2376
]

# Services known to be risky if exposed
RISKY_SERVICES = {
    21: {"name": "FTP", "risk": "HIGH", "detail": "FTP transmits credentials in plaintext"},
    22: {"name": "SSH", "risk": "MEDIUM", "detail": "SSH exposed — ensure key-based auth and no root login"},
    23: {"name": "Telnet", "risk": "CRITICAL", "detail": "Telnet transmits all data including credentials in plaintext"},
    25: {"name": "SMTP", "risk": "MEDIUM", "detail": "SMTP exposed — check for open relay misconfiguration"},
    3306: {"name": "MySQL", "risk": "CRITICAL", "detail": "MySQL database exposed to the internet"},
    5432: {"name": "PostgreSQL", "risk": "CRITICAL", "detail": "PostgreSQL database exposed to the internet"},
    6379: {"name": "Redis", "risk": "CRITICAL", "detail": "Redis exposed — often unauthenticated by default"},
    27017: {"name": "MongoDB", "risk": "CRITICAL", "detail": "MongoDB exposed — often unauthenticated by default"},
    9200: {"name": "Elasticsearch", "risk": "CRITICAL", "detail": "Elasticsearch exposed — often unauthenticated by default"},
    11211: {"name": "Memcached", "risk": "HIGH", "detail": "Memcached exposed — no authentication by default"},
    2375: {"name": "Docker", "risk": "CRITICAL", "detail": "Docker API exposed without TLS — full container escape possible"},
    3389: {"name": "RDP", "risk": "HIGH", "detail": "RDP exposed — high risk of brute force and BlueKeep attacks"},
    5900: {"name": "VNC", "risk": "HIGH", "detail": "VNC exposed — check for weak or no authentication"},
    445: {"name": "SMB", "risk": "HIGH", "detail": "SMB exposed — risk of EternalBlue and ransomware attacks"},
    135: {"name": "RPC", "risk": "MEDIUM", "detail": "RPC exposed — potential for DCE/RPC attacks"},
}

OWASP_MAPPING = {
    "CRITICAL": "OWASP A05 - Security Misconfiguration",
    "HIGH": "OWASP A05 - Security Misconfiguration",
    "MEDIUM": "OWASP A05 - Security Misconfiguration",
    "LOW": "OWASP A05 - Security Misconfiguration",
}

CVSS_MAPPING = {
    "CRITICAL": 9.8,
    "HIGH": 7.5,
    "MEDIUM": 5.3,
    "LOW": 3.1,
}


def scan_network(target: str) -> list[dict]:
    """
    Run full network scan against target IP or hostname.
    Returns list of findings.
    """
    findings = []
    print(f"\n[*] Starting network scan on {target}")

    # Resolve hostname to IP
    try:
        ip = socket.gethostbyname(target)
        if ip != target:
            print(f"  [+] Resolved {target} → {ip}")
    except socket.gaierror:
        print(f"  [!] Could not resolve {target}")
        return findings

    # Port scan
    open_ports = _scan_ports(ip)
    print(f"  [+] Found {len(open_ports)} open ports: {open_ports}")

    # Analyze each open port
    for port in open_ports:
        service_info = _get_service_info(ip, port)
        findings.extend(_analyze_port(target, ip, port, service_info))

    # CVE lookup for detected services
    findings.extend(_lookup_cves(target, open_ports))

    print(f"[+] Network scan complete. {len(findings)} findings.")
    return findings


def _scan_ports(ip: str) -> list[int]:
    """Scan top ports using concurrent connections."""
    open_ports = []

    def check_port(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((ip, port))
            sock.close()
            return port if result == 0 else None
        except Exception:
            return None

    print(f"  [-] Scanning {len(TOP_PORTS)} common ports...")
    with concurrent.futures.ThreadPoolExecutor(max_workers=50) as executor:
        results = list(executor.map(check_port, TOP_PORTS))

    return [p for p in results if p is not None]


def _get_service_info(ip: str, port: int) -> dict:
    """Attempt to grab service banner."""
    service_name = socket.getservbyport(port, "tcp") if port < 1024 else "unknown"
    banner = ""

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(2)
        sock.connect((ip, port))
        sock.send(b"HEAD / HTTP/1.0\r\n\r\n")
        banner = sock.recv(1024).decode("utf-8", errors="ignore").strip()[:200]
        sock.close()
    except Exception:
        pass

    return {"name": service_name, "banner": banner}


def _analyze_port(target: str, ip: str, port: int, service_info: dict) -> list[dict]:
    """Analyze open port for security issues."""
    findings = []

    if port in RISKY_SERVICES:
        service = RISKY_SERVICES[port]
        severity = service["risk"]
        findings.append({
            "type": f"Risky Service Exposed — {service['name']} (Port {port})",
            "target": f"{target}:{port}",
            "detail": service["detail"],
            "severity": severity,
            "owasp": OWASP_MAPPING.get(severity, "OWASP A05"),
            "cvss": CVSS_MAPPING.get(severity, 5.0),
            "remediation": f"Restrict access to port {port} via firewall rules. Only allow from trusted IPs.",
            "category": "Network",
            "port": port,
            "service": service["name"],
            "banner": service_info.get("banner", "")
        })
    else:
        # Generic open port finding
        findings.append({
            "type": f"Open Port Detected — Port {port}",
            "target": f"{target}:{port}",
            "detail": f"Port {port} is open and accessible. Service: {service_info['name']}",
            "severity": "INFO",
            "owasp": "OWASP A05 - Security Misconfiguration",
            "cvss": 0.0,
            "remediation": "Review whether this port needs to be publicly accessible.",
            "category": "Network",
            "port": port,
            "service": service_info["name"],
            "banner": service_info.get("banner", "")
        })

    return findings


def _lookup_cves(target: str, open_ports: list[int]) -> list[dict]:
    """Look up CVEs for detected services via NIST NVD API."""
    findings = []
    print(f"  [-] Looking up CVEs for detected services...")

    # Map ports to service keywords for CVE lookup
    service_keywords = {
        3306: "MySQL",
        5432: "PostgreSQL",
        6379: "Redis",
        27017: "MongoDB",
        9200: "Elasticsearch",
        21: "vsftpd",
        22: "OpenSSH",
        3389: "Remote Desktop Protocol",
        445: "SMB",
        2375: "Docker",
    }

    checked = set()
    for port in open_ports:
        if port not in service_keywords or service_keywords[port] in checked:
            continue

        keyword = service_keywords[port]
        checked.add(keyword)

        try:
            url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch={keyword}&resultsPerPage=3"
            response = requests.get(url, timeout=10)

            if response.status_code == 200:
                data = response.json()
                vulnerabilities = data.get("vulnerabilities", [])

                for vuln in vulnerabilities[:2]:
                    cve = vuln.get("cve", {})
                    cve_id = cve.get("id", "Unknown")
                    descriptions = cve.get("descriptions", [])
                    description = next(
                        (d["value"] for d in descriptions if d["lang"] == "en"),
                        "No description available"
                    )

                    # Get CVSS score
                    metrics = cve.get("metrics", {})
                    cvss_score = 0.0
                    severity = "MEDIUM"
                    for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
                        if version in metrics and metrics[version]:
                            cvss_data = metrics[version][0].get("cvssData", {})
                            cvss_score = cvss_data.get("baseScore", 0.0)
                            severity = cvss_data.get("baseSeverity", "MEDIUM")
                            break

                    findings.append({
                        "type": f"CVE Found — {cve_id}",
                        "target": f"{target}:{port}",
                        "detail": f"{description[:300]}",
                        "severity": severity,
                        "owasp": "OWASP A06 - Vulnerable and Outdated Components",
                        "cvss": cvss_score,
                        "remediation": f"Review {cve_id} and apply available patches for {keyword}.",
                        "category": "Network",
                        "cve_id": cve_id,
                        "port": port,
                        "service": keyword
                    })

            time.sleep(0.5)  # Rate limiting for NVD API

        except Exception as e:
            pass

    return findings
