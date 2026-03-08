from __future__ import annotations

from collections import defaultdict
from dataclasses import asdict
from typing import Any

import yaml

from secureops_compass.rules import (
    Finding,
    evaluate_devsecops,
    evaluate_identity,
    evaluate_network,
    evaluate_pam,
    evaluate_unix,
)

DOMAINS = ["network", "identity", "pam", "unix", "devsecops", "governance"]


def load_inventory(path: str) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle) or {}
    if not isinstance(data, dict):
        raise ValueError("Inventory file must define a YAML object at the top level.")
    return data


def score_domain(findings: list[Finding], domain: str) -> int:
    penalty = sum(f.score_impact for f in findings if f.domain == domain)
    return max(0, 100 - penalty)


def overall_score(domain_scores: dict[str, int]) -> int:
    if not domain_scores:
        return 0
    return round(sum(domain_scores.values()) / len(domain_scores))


def assess(data: dict[str, Any]) -> dict[str, Any]:
    findings: list[Finding] = []
    findings.extend(evaluate_network(data))
    findings.extend(evaluate_identity(data))
    findings.extend(evaluate_pam(data))
    findings.extend(evaluate_unix(data))
    findings.extend(evaluate_devsecops(data))

    domain_scores = {domain: score_domain(findings, domain) for domain in DOMAINS}

    grouped_findings: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for finding in findings:
        grouped_findings[finding.domain].append(asdict(finding))

    return {
        "organization": data.get("organization", {}),
        "overall_score": overall_score(domain_scores),
        "domain_scores": domain_scores,
        "total_findings": len(findings),
        "findings": grouped_findings,
    }
