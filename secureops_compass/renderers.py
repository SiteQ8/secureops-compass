from __future__ import annotations

import json
from typing import Any


def render_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2)


def render_markdown(result: dict[str, Any]) -> str:
    org = result.get("organization", {})
    lines: list[str] = []
    lines.append(f"# Security Posture Report: {org.get('name', 'Unknown Organization')}")
    if org.get("industry"):
        lines.append("")
        lines.append(f"**Industry:** {org['industry']}")

    lines.append("")
    lines.append("## Executive Summary")
    lines.append("")
    lines.append(f"- **Overall Score:** {result['overall_score']}/100")
    lines.append(f"- **Total Findings:** {result['total_findings']}")
    lines.append("")
    lines.append("## Domain Scores")
    lines.append("")
    for domain, score in result.get("domain_scores", {}).items():
        lines.append(f"- **{domain.title()}**: {score}/100")

    lines.append("")
    lines.append("## Findings")

    findings = result.get("findings", {})
    if not findings:
        lines.append("")
        lines.append("No material findings were identified from the supplied inventory.")
        return "\n".join(lines)

    for domain, entries in findings.items():
        lines.append("")
        lines.append(f"### {domain.title()}")
        for entry in entries:
            lines.append("")
            lines.append(f"#### {entry['title']}")
            lines.append(f"- **Severity:** {entry['severity'].title()}")
            lines.append(f"- **NIST CSF Mapping:** {entry['nist_csf']}")
            lines.append(f"- **Why it matters:** {entry['description']}")
            lines.append(f"- **Recommendation:** {entry['recommendation']}")

    return "\n".join(lines)
