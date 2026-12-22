"""The questions. Each one reads one answer in the inventory, and an answer that is missing counts as a gap."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

DOMAINS = {
    "network": "Network",
    "identity": "Identity",
    "pam": "Privileged access",
    "unix": "Unix servers",
    "devsecops": "Software delivery",
    "governance": "Governance",
}
SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(slots=True)
class Finding:
    domain: str
    title: str
    severity: str
    score_impact: int
    description: str
    recommendation: str
    nist_csf: str


def is_true(value: Any) -> bool:
    return value is True


def has_items(value: Any) -> bool:
    return isinstance(value, (list, tuple)) and len(value) > 0


def has_started(value: Any) -> bool:
    return str(value or "unknown").strip().lower() not in {"none", "unknown", "initial", "ad hoc"}


def within_30_days(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool) and value <= 30


@dataclass(frozen=True, slots=True)
class Rule:
    domain: str
    field: str
    question: str
    title: str
    severity: str
    points: int
    why: str
    fix: str
    csf: str
    passes: Callable[[Any], bool] = is_true

    @property
    def key(self) -> str:
        return f"{self.domain}.{self.field}"

    def finding(self) -> Finding:
        return Finding(self.domain, self.title, self.severity, self.points, self.why, self.fix, self.csf)


RULES = (
    # Network
    Rule(
        "network", "segmented",
        "Are users, servers and critical systems on separate segments?",
        "The network is not segmented", "high", 18,
        "Whoever takes over one machine can reach the others.",
        "Define zones, give the critical systems their own, and allow only the traffic each one needs.",
        "PR.IR-01",
    ),
    Rule(
        "network", "east_west_controls",
        "Is traffic between internal systems filtered?",
        "Traffic between internal systems is not filtered", "high", 14,
        "An attacker who is inside moves from one server to the next without meeting a rule.",
        "Allow the flows each workload needs between servers, and deny the rest.",
        "PR.IR-01",
    ),
    Rule(
        "network", "admin_plane_isolated",
        "Are management interfaces on a network of their own?",
        "Administration runs over the ordinary network", "medium", 10,
        "Management interfaces can be reached from a user's machine, and so from malware on it.",
        "Put them behind a bastion on a separate network, and let administrators in from managed devices only.",
        "PR.IR-01",
    ),
    Rule(
        "network", "zero_trust_maturity",
        "How far has zero trust gone? None, ad hoc, initial and unknown count as a gap.",
        "Zero trust has hardly started", "medium", 8,
        "Access still depends on where a request comes from, and not on who sends it and from which device.",
        "Write a plan that starts with identity and the state of devices, then segments, then a check on every request.",
        "PR.IR-01", has_started,
    ),
    # Identity
    Rule(
        "identity", "mfa_for_admins",
        "Does every administrator sign in with a second factor?",
        "Some administrators sign in without a second factor", "critical", 20,
        "One stolen password is enough to take an account that can change everything.",
        "Require a factor that cannot be phished, such as a passkey or a hardware key, for every administrator.",
        "PR.AA-03",
    ),
    Rule(
        "identity", "central_idp",
        "Do applications sign people in through one identity provider?",
        "There is no central identity provider", "high", 15,
        "Each system keeps its own accounts, so nobody can see or close all the access of one person.",
        "Bring sign in to one provider, and connect SaaS and internal applications to it by federation.",
        "PR.AA-01",
    ),
    Rule(
        "identity", "providers",
        "Which identity providers are in use? A list.",
        "The identity providers are not listed", "medium", 6,
        "What is not on a list is not reviewed, and a forgotten provider keeps letting people in.",
        "List every provider for staff, partners and customers, what trusts it, and who creates accounts in it.",
        "ID.AM-02", has_items,
    ),
    Rule(
        "identity", "quarterly_access_reviews",
        "Is access reviewed every quarter?",
        "Access is not reviewed every quarter", "medium", 10,
        "People change jobs and keep what they had, and nobody notices.",
        "Let the owner of each critical application confirm its list every quarter, and remove what is not confirmed.",
        "PR.AA-05",
    ),
    Rule(
        "identity", "break_glass_protected",
        "Are the emergency accounts in a vault, with an alert when one is used?",
        "The emergency accounts are not protected", "high", 12,
        "They pass the other controls by design, so a leaked password here opens everything.",
        "Keep them in a vault, change the password after each use, and raise an alert the moment one signs in.",
        "PR.AA-01",
    ),
    # Privileged access
    Rule(
        "pam", "jit_access",
        "Are administrator rights given for a limited time?",
        "Administrator rights are permanent", "high", 14,
        "Rights that are always on can be stolen at any hour.",
        "Give them for the task and for a limited time, with an approval that is recorded.",
        "PR.AA-05",
    ),
    Rule(
        "pam", "password_vault",
        "Are privileged passwords kept in a vault?",
        "Privileged passwords are not in a vault", "critical", 18,
        "They end up in files and in people's heads, where they cannot be changed or watched.",
        "Move passwords, keys and service accounts to a vault that changes them and records who took one.",
        "PR.AA-01",
    ),
    Rule(
        "pam", "session_recording",
        "Are privileged sessions recorded?",
        "Privileged sessions are not recorded", "medium", 8,
        "After an incident nobody can tell what an administrator did, or what somebody did with their account.",
        "Record the sessions on critical systems, and review the ones that look unusual.",
        "DE.CM-03",
    ),
    Rule(
        "pam", "separate_admin_accounts",
        "Do administrators have a separate account for administration?",
        "Administrators work with their everyday account", "high", 12,
        "The account that reads mail and opens links is the one that can change the servers.",
        "Give each administrator a second account for administration only, used from a machine meant for it.",
        "PR.AA-05",
    ),
    # Unix servers
    Rule(
        "unix", "ssh_root_login_disabled",
        "Is root login over SSH switched off?",
        "Root can sign in over SSH", "high", 12,
        "In the logs, everyone who has the password is the same person.",
        "Switch it off, and let people sign in by name and use sudo.",
        "PR.AA-05",
    ),
    Rule(
        "unix", "password_auth_disabled",
        "Does SSH refuse passwords?",
        "SSH accepts passwords", "medium", 10,
        "Guessed and reused passwords work against every server that can be reached.",
        "Accept keys or short lived certificates only.",
        "PR.AA-03",
    ),
    Rule(
        "unix", "edr_installed",
        "Do the Unix servers have EDR, or something that sees the same?",
        "The Unix servers have no EDR", "high", 14,
        "The security team cannot see what happens on them.",
        "Install EDR, or collect the same events another way, and include these servers in the response plan.",
        "DE.CM-09",
    ),
    Rule(
        "unix", "patch_sla_days",
        "Within how many days are updates installed? More than 30 counts as a gap.",
        "Updates take more than 30 days, or nobody measures it", "medium", 8,
        "A published vulnerability stays open for longer than an attacker needs to use it.",
        "Shorten the time, starting with the servers that face the internet.",
        "PR.PS-02", within_30_days,
    ),
    Rule(
        "unix", "sudo_logging",
        "Is the use of sudo logged?",
        "The use of sudo is not logged", "medium", 7,
        "There is no record of who ran what with full rights.",
        "Log it, send it to a central place, and keep administrators from editing it.",
        "PR.PS-04",
    ),
    # Software delivery
    Rule(
        "devsecops", "sast",
        "Is source code scanned in the pipeline?",
        "Source code is not scanned", "medium", 8,
        "Weaknesses in the code are found in production, by someone else.",
        "Scan every pull request, and agree how fast each level has to be fixed.",
        "PR.PS-06",
    ),
    Rule(
        "devsecops", "secret_scanning",
        "Are commits scanned for secrets?",
        "Commits are not scanned for secrets", "high", 12,
        "A key that was committed once stays in the history for everyone who can read it.",
        "Scan before the commit and in the pipeline, and cancel every key that is found.",
        "PR.PS-06",
    ),
    Rule(
        "devsecops", "iac_scanning",
        "Are infrastructure files scanned before they are applied?",
        "Infrastructure files are not scanned", "medium", 9,
        "A wrong setting in one file is repeated in every environment built from it.",
        "Scan Terraform, CloudFormation and Kubernetes files before they are applied, and stop the serious findings.",
        "PR.PS-01",
    ),
    Rule(
        "devsecops", "dependency_scanning",
        "Are libraries checked for known vulnerabilities?",
        "Libraries are not checked for known vulnerabilities", "medium", 9,
        "A program carries the vulnerabilities of the libraries inside it.",
        "Check them on every build, and set a time limit for upgrading the critical ones.",
        "ID.RA-01",
    ),
    Rule(
        "devsecops", "exceptions_tracked",
        "Are security exceptions recorded, with an end date?",
        "Security exceptions are not recorded", "medium", 7,
        "A temporary exception with no date becomes permanent.",
        "Keep a register with an owner, a reason, an end date, and what protects you meanwhile.",
        "ID.RA-07",
    ),
    # Governance
    Rule(
        "governance", "risk_register",
        "Is there a risk register that is kept up to date?",
        "The risk register is missing or out of date", "medium", 8,
        "Risks are known to some people and owned by nobody.",
        "Write down each risk with its owner, its treatment and the date of its next review.",
        "GV.RM-06",
    ),
    Rule(
        "governance", "incident_tabletop_last_12_months",
        "Was there an incident exercise in the last 12 months?",
        "There was no incident exercise in the last 12 months", "low", 5,
        "A real incident is a bad time to read the plan for the first time.",
        "Walk through one scenario a year with IT, legal, communications and management, and write down what to change.",
        "ID.IM-02",
    ),
    Rule(
        "governance", "nist_csf_adopted",
        "Is NIST CSF the common framework for controls and reports?",
        "NIST CSF is not used as the common framework", "low", 5,
        "Each team reports in its own words, and progress cannot be compared.",
        "Map the controls and the plan to the functions and categories of NIST CSF.",
        "GV.RM-05",
    ),
)


def evaluate(data: dict[str, Any]) -> list[Finding]:
    findings = []
    for rule in RULES:
        section = data.get(rule.domain)
        answer = section.get(rule.field) if isinstance(section, dict) else None
        if not rule.passes(answer):
            findings.append(rule.finding())
    return findings
