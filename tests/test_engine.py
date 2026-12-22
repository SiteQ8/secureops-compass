import json
import re
import sys
from pathlib import Path

import pytest

from secureops_compass import cli
from secureops_compass.engine import assess, load_inventory, parse_inventory
from secureops_compass.renderers import by_severity, render_html, render_json, render_markdown
from secureops_compass.rules import DOMAINS, RULES, SEVERITIES

ROOT = Path(__file__).resolve().parent.parent
SAMPLE = ROOT / "examples" / "sample_inventory.yml"


def test_the_sample_scores_what_the_readme_says():
    result = assess(load_inventory(str(SAMPLE)))
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert result["overall_score"] == 85
    assert result["total_findings"] == 10
    assert "85 of 100" in readme


def test_everything_in_place_is_100():
    answers = {"network": {"zero_trust_maturity": "established"}, "identity": {"providers": ["One"]}, "unix": {"patch_sla_days": 14}}
    for rule in RULES:
        answers.setdefault(rule.domain, {}).setdefault(rule.field, True)
    result = assess(answers)
    assert result["overall_score"] == 100
    assert result["findings"] == {}
    assert "No gaps" in render_markdown(result)


@pytest.mark.parametrize("text", ["", "network:\nidentity:\n", "organization:\nnetwork: yes\n"])
def test_what_is_missing_counts_as_a_gap(text):
    result = assess(parse_inventory(text))
    assert result["total_findings"] == len(RULES) and result["overall_score"] == 54
    assert "Unnamed organisation" in render_markdown(result)


def test_the_second_factor_belongs_to_identity():
    result = assess({"identity": {"mfa_for_admins": False}})
    assert any("second factor" in gap["title"] for gap in result["findings"]["identity"])


@pytest.mark.parametrize("days, gap", [(14, False), (30, False), (31, True), ("monthly", True), (True, True), (None, True)])
def test_days_for_updates(days, gap):
    titles = [entry["title"] for entry in assess({"unix": {"patch_sla_days": days}})["findings"]["unix"]]
    assert any("30 days" in title for title in titles) is gap


def test_rules_are_complete():
    assert len({rule.key for rule in RULES}) == len(RULES)
    for rule in RULES:
        assert rule.domain in DOMAINS and rule.severity in SEVERITIES and rule.points > 0
        assert re.fullmatch(r"(GV|ID|PR|DE|RS|RC)\.[A-Z]{2}-\d\d", rule.csf), rule.key
    points = {level: {rule.points for rule in RULES if rule.severity == level} for level in SEVERITIES}
    assert points["critical"] == {18, 20} and min(points["high"]) == 12 and max(points["high"]) == 18
    assert min(points["medium"]) == 6 and max(points["medium"]) == 10 and points["low"] == {5}


def test_the_readme_lists_every_question():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for rule in RULES:
        assert f"| `{rule.key}` | {rule.question} | {rule.points} | {rule.csf} |" in readme, rule.key


def test_reports():
    result = assess({"organization": {"name": "<b>Test</b>", "industry": "Retail & more"}})
    page = render_html(result)
    assert "&lt;b&gt;Test&lt;/b&gt;" in page and "<b>Test" not in page
    assert page.count('class="gap"') == len(RULES)
    assert by_severity(result)[0]["severity"] == "critical"
    assert json.loads(render_json(result))["total_findings"] == len(RULES)


def test_the_command_line(monkeypatch, capsys, tmp_path):
    out = tmp_path / "report.html"
    monkeypatch.setattr(sys, "argv", ["secureops-compass", "assess", str(SAMPLE), "--format", "html", "--output", str(out)])
    assert cli.main() == 0 and "Example Corp" in out.read_text(encoding="utf-8")
    monkeypatch.setattr(sys, "argv", ["secureops-compass", "assess", str(tmp_path / "none.yml")])
    assert cli.main() == 2 and "cannot read" in capsys.readouterr().err
    monkeypatch.setattr(sys, "argv", ["secureops-compass", "questions"])
    assert cli.main() == 0 and "identity.mfa_for_admins" in capsys.readouterr().out
