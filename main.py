"""
ScanIQ — AI-Powered Security Scanner
Scans web applications and network infrastructure for vulnerabilities.
Maps findings to OWASP Top 10, generates AI-powered analysis,
and produces professional PDF + Markdown reports.

Usage:
    python main.py --target example.com
    python main.py --target example.com --scan-type web
    python main.py --target 192.168.1.1 --scan-type network
    python main.py --target example.com --scan-type both

Author: Sunny Bhardwaj
GitHub: https://github.com/sunnyoncloud9/scaniq
"""

import argparse
import os
import sys
from src.scanner.web_scanner import scan_web
from src.scanner.network_scanner import scan_network
from src.ai.analyzer import analyze_findings
from src.reports.report_generator import generate_reports

BANNER = """
 ____                  ___ ___  
/ ___|  ___ __ _ _ __ |_ _/ _ \ 
\\___ \\ / __/ _` | '_ \\ | | | | |
 ___) | (_| (_| | | | || | |_| |
|____/ \\___\\__,_|_| |_|___\\__\\_\\

        AI-Powered Security Scanner v1.0.0
        Author: Sunny Bhardwaj | github.com/sunnyoncloud9
        Web • Network • AI Analysis • PDF Reports
"""


def main():
    print(BANNER)

    parser = argparse.ArgumentParser(
        description="ScanIQ — AI-Powered Security Scanner"
    )
    parser.add_argument(
        "--target", type=str, required=True,
        help="Target URL or IP address (e.g. example.com or 192.168.1.1)"
    )
    parser.add_argument(
        "--scan-type", type=str, default="both",
        choices=["web", "network", "both"],
        help="Type of scan to run (default: both)"
    )
    parser.add_argument(
        "--output-dir", type=str, default="reports",
        help="Directory to save reports (default: reports/)"
    )
    parser.add_argument(
        "--no-ai", action="store_true",
        help="Skip AI analysis (faster, no API key required)"
    )

    args = parser.parse_args()

    # Get API key
    api_key = os.environ.get("GROQ_API_KEY")
    if not api_key and not args.no_ai:
        print("[!] GROQ_API_KEY not set. Running without AI analysis.")
        print("    Get a free key at: https://console.groq.com")
        args.no_ai = True

    print(f"[*] Target     : {args.target}")
    print(f"[*] Scan Type  : {args.scan_type}")
    print(f"[*] AI Analysis: {'Disabled' if args.no_ai else 'Enabled (Groq)'}")
    print(f"[*] Output Dir : {args.output_dir}")
    print(f"\n{'='*60}")

    all_findings = []

    # Run web scan
    if args.scan_type in ["web", "both"]:
        web_findings = scan_web(args.target)
        all_findings.extend(web_findings)

    # Run network scan
    if args.scan_type in ["network", "both"]:
        # Extract hostname/IP from URL if needed
        target = args.target.replace("https://", "").replace("http://", "").split("/")[0]
        network_findings = scan_network(target)
        all_findings.extend(network_findings)

    print(f"\n{'='*60}")
    print(f"[*] Total findings: {len(all_findings)}")

    if not all_findings:
        print("[+] No findings detected. Target appears secure.")
        sys.exit(0)

    # AI Analysis
    if not args.no_ai and api_key:
        analysis = analyze_findings(all_findings, args.target, api_key)
    else:
        # Basic analysis without AI
        from src.ai.analyzer import _calculate_risk_score
        risk = _calculate_risk_score(all_findings)
        analysis = {
            "findings": [{**f, "ai_explanation": ""} for f in all_findings],
            "executive_summary": f"Security scan of {args.target} identified {len(all_findings)} findings.",
            "risk_score": risk,
            "priority_actions": [f["remediation"] for f in all_findings[:5]],
            "target": args.target,
            "total_findings": len(all_findings)
        }

    # Generate reports
    print(f"\n{'='*60}")
    print("[*] Generating reports...")
    report_paths = generate_reports(analysis, args.output_dir)

    # Print summary
    risk = analysis["risk_score"]
    print(f"\n{'='*60}")
    print("📊 SCAN SUMMARY")
    print(f"{'='*60}")
    print(f"  Target       : {args.target}")
    print(f"  Risk Level   : {risk['level']} (Score: {risk['score']}/100)")
    print(f"  Total Findings: {len(all_findings)}")
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        count = risk["severity_counts"].get(sev, 0)
        if count > 0:
            print(f"  {sev:<10}: {count}")
    print(f"\n  PDF Report   : {report_paths['pdf']}")
    print(f"  MD Report    : {report_paths['markdown']}")
    print(f"{'='*60}\n")

    # Exit with error code if critical/high findings
    critical = risk["severity_counts"].get("CRITICAL", 0)
    high = risk["severity_counts"].get("HIGH", 0)
    if critical > 0 or high > 0:
        sys.exit(1)
    sys.exit(0)


if __name__ == "__main__":
    main()
