from __future__ import annotations

from dataclasses import asdict
from typing import Any

import yaml

from secureops_compass.rules import DOMAINS, Finding, evaluate


def parse_inventory(text: str) -> dict[str, Any]:
    data = yaml.safe_load(text) or {}
    if not isinstance(data, dict):
        raise ValueError("the inventory must start with sections such as network: and identity:")
    return data


def load_inventory(path: str) -> dict[str, Any]:
    with open(path, encoding="utf-8") as handle:
        return parse_inventory(handle.read())


def score_domain(findings: list[Finding], domain: str) -> int:
    return max(0, 100 - sum(f.score_impact for f in findings if f.domain == domain))


def overall_score(domain_scores: dict[str, int]) -> int:
    return round(sum(domain_scores.values()) / len(domain_scores)) if domain_scores else 0


def assess(data: dict[str, Any]) -> dict[str, Any]:
    findings = evaluate(data)
    domain_scores = {domain: score_domain(findings, domain) for domain in DOMAINS}
    grouped: dict[str, list[dict[str, Any]]] = {}
    for finding in findings:
        grouped.setdefault(finding.domain, []).append(asdict(finding))
    organization = data.get("organization")
    return {
        "organization": organization if isinstance(organization, dict) else {},
        "overall_score": overall_score(domain_scores),
        "domain_scores": domain_scores,
        "total_findings": len(findings),
        "findings": grouped,
    }
