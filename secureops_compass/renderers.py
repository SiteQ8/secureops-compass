from __future__ import annotations

import json
from html import escape
from typing import Any

from secureops_compass.rules import DOMAINS, SEVERITIES


def _name(result: dict[str, Any]) -> str:
    return str(result.get("organization", {}).get("name") or "Unnamed organisation")


def by_severity(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Every gap in one list, the worst first."""
    gaps = [gap for entries in result.get("findings", {}).values() for gap in entries]
    return sorted(gaps, key=lambda gap: (SEVERITIES.index(gap["severity"]), -gap["score_impact"]))


def summary(result: dict[str, Any]) -> str:
    gaps = by_severity(result)
    if not gaps:
        return "No gaps in the answers given."
    counts = [(level, sum(gap["severity"] == level for gap in gaps)) for level in SEVERITIES]
    parts = [f"{count} {level}" for level, count in counts if count]
    return f"{len(gaps)} {'gap' if len(gaps) == 1 else 'gaps'}: {', '.join(parts)}."


def render_json(result: dict[str, Any]) -> str:
    return json.dumps(result, indent=2, ensure_ascii=False)


def render_markdown(result: dict[str, Any]) -> str:
    industry = result.get("organization", {}).get("industry")
    lines = [f"# Security posture: {_name(result)}", ""]
    if industry:
        lines += [f"Industry: {industry}", ""]
    lines += [f"**{result['overall_score']} of 100.** {summary(result)}", "", "| Area | Score |", "|---|---|"]
    lines += [f"| {DOMAINS.get(domain, domain)} | {score} |" for domain, score in result["domain_scores"].items()]
    for domain, entries in result.get("findings", {}).items():
        lines += ["", f"## {DOMAINS.get(domain, domain)}"]
        for gap in entries:
            lines += [
                "",
                f"### {gap['title']}",
                "",
                f"Severity: {gap['severity']}. NIST CSF 2.0: {gap['nist_csf']}.",
                "",
                f"- Why it matters: {gap['description']}",
                f"- What to do: {gap['recommendation']}",
            ]
    return "\n".join(lines) + "\n"


STYLE = """
:root { --ink: #1f2a23; --soft: #5a675f; --line: #dbe1dc; --paper: #ffffff; --ground: #f3f5f2; --base: #36453b; --bar: #d9691e;
  --critical: #9f1d1d; --high: #a8480c; --medium: #7a5a00; --low: #45604f; }
* { box-sizing: border-box; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 400 16px/1.6 "Segoe UI", system-ui, -apple-system, "Helvetica Neue", Arial, sans-serif; }
main { width: min(940px, 100% - 32px); margin: 32px auto; padding: clamp(24px, 6vw, 56px); background: var(--paper); border: 1px solid var(--line); }
h1, h2, h3, p, dl, dd { margin: 0; }
h1 { font-size: 32px; line-height: 1.25; }
h2 { margin-top: 48px; padding-bottom: 10px; border-bottom: 2px solid var(--base); font-size: 21px; line-height: 1.35; }
h3 { font-size: 17px; line-height: 1.45; }
.sub { margin-top: 4px; color: var(--soft); }
.top { display: grid; grid-template-columns: 220px minmax(0, 1fr); gap: 24px 48px; margin-top: 36px; align-items: center; }
.score b { display: block; color: var(--base); font-size: 76px; line-height: 1; font-variant-numeric: tabular-nums; }
.score span { display: block; color: var(--soft); }
.score b + span { margin-top: 8px; }
.areas div { display: grid; grid-template-columns: 148px minmax(0, 1fr) 40px; gap: 16px; align-items: center; padding-block: 5px; }
.areas dd { height: 10px; background: var(--line); }
.areas dd i { display: block; height: 100%; background: var(--bar); }
.areas dd:last-child { height: auto; background: none; text-align: right; font-variant-numeric: tabular-nums; }
.gap { display: grid; grid-template-columns: minmax(0, 1fr) 168px; gap: 4px 40px; padding-block: 20px; border-bottom: 1px solid var(--line); break-inside: avoid; }
.gap p { margin-top: 4px; }
.gap .why { color: var(--soft); }
.gap dl { color: var(--soft); font-size: 15px; }
.gap dl .level { font-weight: 600; }
.critical { color: var(--critical); } .high { color: var(--high); } .medium { color: var(--medium); } .low { color: var(--low); }
.note { margin-top: 32px; color: var(--soft); font-size: 15px; }
@media (max-width: 640px) { .top, .gap { grid-template-columns: minmax(0, 1fr); } .areas div { grid-template-columns: 124px minmax(0, 1fr) 32px; } .gap dl { display: flex; flex-wrap: wrap; gap: 0 16px; } }
@media print { body { background: none; } main { width: auto; margin: 0; padding: 0; border: 0; } .areas dd, .areas dd i { print-color-adjust: exact; -webkit-print-color-adjust: exact; } }
"""


def render_html(result: dict[str, Any]) -> str:
    """One page with its own style, to open in a browser or to print."""
    name, industry = escape(_name(result)), result.get("organization", {}).get("industry")
    areas = "\n".join(
        f'<div><dt>{DOMAINS.get(domain, escape(domain))}</dt><dd><i style="width:{score}%"></i></dd><dd>{score}</dd></div>'
        for domain, score in result["domain_scores"].items()
    )
    gaps = "\n".join(
        f'<article class="gap"><div><h3>{escape(gap["title"])}</h3><p class="why">{escape(gap["description"])}</p>'
        f'<p>{escape(gap["recommendation"])}</p></div><dl><dd class="level {gap["severity"]}">{gap["severity"].title()}</dd>'
        f'<dd>{DOMAINS[gap["domain"]]}</dd><dd>NIST CSF {gap["nist_csf"]}</dd></dl></article>'
        for gap in by_severity(result)
    )
    body = f"<h2>What to fix, the worst first</h2>\n{gaps}" if gaps else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security posture: {name}</title>
<style>{STYLE}</style>
</head>
<body>
<main>
<h1>{name}</h1>
<p class="sub">Security posture{", " + escape(str(industry)) if industry else ""}</p>
<div class="top">
<p class="score"><b>{result["overall_score"]}</b><span>of 100</span><span>{summary(result)}</span></p>
<dl class="areas">
{areas}
</dl>
</div>
{body}
<p class="note">The score comes from the answers in the inventory. Nothing was scanned, and a question without an answer counts as a gap. The codes are outcomes of NIST CSF 2.0.</p>
</main>
</body>
</html>
"""


RENDERERS = {"markdown": render_markdown, "json": render_json, "html": render_html}
