"""
ScanIQ — AI Analysis Engine
Uses Groq LLM to:
  - Explain findings in plain English
  - Generate risk summaries
  - Provide contextual remediation
  - Score overall security posture
Author: Sunny Bhardwaj
"""

import os
import json
import time
from groq import Groq

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


def analyze_findings(findings: list[dict], target: str, api_key: str) -> dict:
    """
    Use Groq LLM to analyze all findings and generate:
    - Plain English explanations
    - Executive summary
    - Risk score
    - Priority remediation steps
    """
    client = Groq(api_key=api_key)

    print(f"\n[*] Running AI analysis on {len(findings)} findings...")

    # Sort findings by severity
    sorted_findings = sorted(
        findings,
        key=lambda x: SEVERITY_ORDER.get(x.get("severity", "INFO"), 4)
    )

    # Generate plain English explanations for each finding
    enriched_findings = []
    for i, finding in enumerate(sorted_findings):
        print(f"  [-] Analyzing finding {i+1}/{len(sorted_findings)}: {finding['type'][:50]}...")
        enriched = _explain_finding(client, finding, target)
        enriched_findings.append(enriched)
        time.sleep(0.3)  # Rate limiting

    # Generate executive summary
    print(f"  [-] Generating executive summary...")
    executive_summary = _generate_executive_summary(client, enriched_findings, target)

    # Generate risk score
    risk_score = _calculate_risk_score(findings)

    # Generate priority actions
    print(f"  [-] Generating priority remediation plan...")
    priority_actions = _generate_priority_actions(client, enriched_findings, target)

    return {
        "findings": enriched_findings,
        "executive_summary": executive_summary,
        "risk_score": risk_score,
        "priority_actions": priority_actions,
        "target": target,
        "total_findings": len(findings)
    }


def _explain_finding(client: Groq, finding: dict, target: str) -> dict:
    """Generate plain English explanation for a single finding."""
    prompt = f"""You are a senior security engineer explaining a vulnerability to a client.

Finding:
- Type: {finding['type']}
- Target: {finding['target']}
- Detail: {finding['detail']}
- Severity: {finding['severity']}
- OWASP: {finding.get('owasp', 'N/A')}
- CVSS Score: {finding.get('cvss', 0.0)}

Write a 2-3 sentence plain English explanation of:
1. What this vulnerability is
2. What an attacker could do with it
3. How urgent it is to fix

Be direct and non-technical enough for a business stakeholder to understand.
Keep it under 100 words."""

    try:
        response = client.chat.completions.create(
            model="llama3-8b-8192",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=200,
            temperature=0.3
        )
        ai_explanation = response.choices[0].message.content or ""
    except Exception as e:
        ai_explanation = f"Manual review required. {finding['detail']}"

    return {**finding, "ai_explanation": ai_explanation}


def _generate_executive_summary(client: Groq, findings: list[dict], target: str) -> str:
    """Generate an executive summary of all findings."""
    severity_counts = {}
    for f in findings:
        sev = f.get("severity", "INFO")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    findings_summary = "\n".join([
        f"- [{f['severity']}] {f['type']}: {f['detail'][:100]}"
        for f in findings[:10]
    ])

    prompt = f"""You are a CISO writing an executive security summary for {target}.

Security scan results:
- Critical: {severity_counts.get('CRITICAL', 0)}
- High: {severity_counts.get('HIGH', 0)}
- Medium: {severity_counts.get('MEDIUM', 0)}
- Low: {severity_counts.get('LOW', 0)}

Top findings:
{findings_summary}

Write a 3-4 sentence executive summary that:
1. States the overall security posture
2. Highlights the most critical risks
3. Gives a clear recommendation

Be professional and direct. No bullet points, just prose."""

    try:
        response = client.chat.completions.create(
            model="llama3-8b-8192",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300,
            temperature=0.3
        )
        return response.choices[0].message.content or "Executive summary unavailable."
    except Exception:
        return f"Security scan of {target} identified {len(findings)} findings requiring attention."


def _generate_priority_actions(client: Groq, findings: list[dict], target: str) -> list[str]:
    """Generate top 5 priority remediation actions."""
    critical_high = [f for f in findings if f.get("severity") in ["CRITICAL", "HIGH"]][:5]

    if not critical_high:
        return ["No critical or high severity findings — maintain current security posture."]

    findings_text = "\n".join([
        f"{i+1}. [{f['severity']}] {f['type']}: {f['remediation']}"
        for i, f in enumerate(critical_high)
    ])

    prompt = f"""You are a security consultant for {target}.

Top critical/high findings:
{findings_text}

Generate exactly 5 priority remediation actions in order of urgency.
Format as a numbered list. Each action should be specific and actionable.
Keep each action under 20 words."""

    try:
        response = client.chat.completions.create(
            model="llama3-8b-8192",
            messages=[{"role": "user", "content": prompt}],
            max_tokens=300,
            temperature=0.3
        )
        text = response.choices[0].message.content or ""
        lines = [l.strip() for l in text.split("\n") if l.strip() and l[0].isdigit()]
        return lines[:5] if lines else [text]
    except Exception:
        return [f["remediation"] for f in critical_high[:5]]


def _calculate_risk_score(findings: list[dict]) -> dict:
    """Calculate overall risk score (0-100)."""
    weights = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 8, "LOW": 3, "INFO": 0}
    severity_counts = {}

    for f in findings:
        sev = f.get("severity", "INFO")
        severity_counts[sev] = severity_counts.get(sev, 0) + 1

    raw_score = sum(
        severity_counts.get(sev, 0) * weight
        for sev, weight in weights.items()
    )
    score = min(100, raw_score)

    if score >= 75:
        level = "CRITICAL"
        color = "red"
    elif score >= 50:
        level = "HIGH"
        color = "orange"
    elif score >= 25:
        level = "MEDIUM"
        color = "yellow"
    else:
        level = "LOW"
        color = "green"

    return {
        "score": score,
        "level": level,
        "color": color,
        "severity_counts": severity_counts
    }
