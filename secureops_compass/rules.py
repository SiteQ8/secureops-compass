from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class Finding:
    domain: str
    title: str
    severity: str
    score_impact: int
    description: str
    recommendation: str
    nist_csf: str


def _bool(value: Any, default: bool = False) -> bool:
    if isinstance(value, bool):
        return value
    return default


def evaluate_network(data: dict[str, Any]) -> list[Finding]:
    network = data.get("network", {})
    identity = data.get("identity", {})
    findings: list[Finding] = []

    if not _bool(network.get("segmented")):
        findings.append(
            Finding(
                domain="network",
                title="Network segmentation is not consistently implemented",
                severity="high",
                score_impact=18,
                description="The environment appears to rely on a flat or weakly segmented architecture, increasing blast radius during compromise.",
                recommendation="Define trust zones, segment critical assets, and restrict lateral movement between user, server, and administrative networks.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(network.get("east_west_controls")):
        findings.append(
            Finding(
                domain="network",
                title="East-west traffic controls are limited",
                severity="high",
                score_impact=14,
                description="Internal traffic filtering is limited, reducing the ability to contain attackers after initial access.",
                recommendation="Enforce internal ACLs, micro-segmentation, and workload-aware policy controls for east-west paths.",
                nist_csf="PR.PT",
            )
        )

    if not _bool(network.get("admin_plane_isolated")):
        findings.append(
            Finding(
                domain="network",
                title="Administrative plane is not isolated",
                severity="medium",
                score_impact=10,
                description="Privileged administration paths are not separated from standard user traffic or unmanaged devices.",
                recommendation="Isolate management interfaces, bastion access, and administrative workflows from general-purpose user networks.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(identity.get("mfa_for_admins")):
        findings.append(
            Finding(
                domain="network",
                title="Privileged users do not have complete MFA coverage",
                severity="critical",
                score_impact=20,
                description="Missing MFA for privileged workflows materially increases account takeover risk.",
                recommendation="Require phishing-resistant MFA for privileged accounts and remote administration paths.",
                nist_csf="PR.AC",
            )
        )

    maturity = str(network.get("zero_trust_maturity", "unknown")).lower()
    if maturity in {"initial", "ad hoc", "unknown", "none"}:
        findings.append(
            Finding(
                domain="network",
                title="Zero Trust maturity is early-stage",
                severity="medium",
                score_impact=8,
                description="The organization has limited evidence of continuous verification, device trust, and policy-based access decisions.",
                recommendation="Adopt a Zero Trust roadmap covering identity, device posture, segmentation, continuous authorization, and telemetry.",
                nist_csf="ID.GV",
            )
        )

    return findings


def evaluate_identity(data: dict[str, Any]) -> list[Finding]:
    identity = data.get("identity", {})
    findings: list[Finding] = []

    if not _bool(identity.get("central_idp")):
        findings.append(
            Finding(
                domain="identity",
                title="No centralized identity provider strategy detected",
                severity="high",
                score_impact=15,
                description="Decentralized identity creates inconsistent authentication, provisioning, and audit visibility.",
                recommendation="Consolidate identity through a central IdP and standardize federation for SaaS and internal platforms.",
                nist_csf="PR.AC",
            )
        )

    providers = identity.get("providers", []) or []
    if len(providers) == 0:
        findings.append(
            Finding(
                domain="identity",
                title="Identity provider inventory is incomplete",
                severity="medium",
                score_impact=6,
                description="The assessment could not identify managed identity providers for workforce or customer identity use cases.",
                recommendation="Document identity providers, trust relationships, and provisioning boundaries across workforce and external identities.",
                nist_csf="ID.AM",
            )
        )

    if not _bool(identity.get("quarterly_access_reviews")):
        findings.append(
            Finding(
                domain="identity",
                title="Periodic access reviews are not consistently performed",
                severity="medium",
                score_impact=10,
                description="Entitlement creep and stale access may remain undetected without recurring reviews.",
                recommendation="Implement quarterly access certification for privileged, high-risk, and business-critical applications.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(identity.get("break_glass_protected")):
        findings.append(
            Finding(
                domain="identity",
                title="Break-glass accounts lack strong protection controls",
                severity="high",
                score_impact=12,
                description="Emergency access accounts are present without clear guardrails, monitoring, or vaulting.",
                recommendation="Vault emergency accounts, rotate credentials, restrict use, alert on activation, and review all activity.",
                nist_csf="DE.AE",
            )
        )

    return findings


def evaluate_pam(data: dict[str, Any]) -> list[Finding]:
    pam = data.get("pam", {})
    findings: list[Finding] = []

    if not _bool(pam.get("jit_access")):
        findings.append(
            Finding(
                domain="pam",
                title="Just-in-time privileged access is not enabled",
                severity="high",
                score_impact=14,
                description="Standing privilege increases the risk and impact of credential misuse.",
                recommendation="Adopt just-in-time elevation and time-bound administrative access for privileged roles.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(pam.get("password_vault")):
        findings.append(
            Finding(
                domain="pam",
                title="Privileged credentials are not centrally vaulted",
                severity="critical",
                score_impact=18,
                description="Unvaulted privileged credentials are harder to rotate, monitor, and protect.",
                recommendation="Use a PAM vault for privileged passwords, secrets, and service credentials.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(pam.get("session_recording")):
        findings.append(
            Finding(
                domain="pam",
                title="Privileged session recording is absent or incomplete",
                severity="medium",
                score_impact=8,
                description="The organization may lack forensic visibility into administrative actions.",
                recommendation="Record or broker privileged sessions for high-risk platforms and review logs for anomalies.",
                nist_csf="DE.CM",
            )
        )

    if not _bool(pam.get("separate_admin_accounts")):
        findings.append(
            Finding(
                domain="pam",
                title="Administrative accounts are not separated from user identities",
                severity="high",
                score_impact=12,
                description="Using the same identity for business and administrative tasks increases attack surface.",
                recommendation="Enforce separate admin accounts, privileged workstations, and controlled elevation paths.",
                nist_csf="PR.AC",
            )
        )

    return findings


def evaluate_unix(data: dict[str, Any]) -> list[Finding]:
    unix = data.get("unix", {})
    findings: list[Finding] = []

    if not _bool(unix.get("ssh_root_login_disabled")):
        findings.append(
            Finding(
                domain="unix",
                title="SSH root login is enabled",
                severity="high",
                score_impact=12,
                description="Allowing direct root login increases the likelihood of privilege abuse and weakens accountability.",
                recommendation="Disable direct root SSH access and require named accounts with sudo-based elevation.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(unix.get("password_auth_disabled")):
        findings.append(
            Finding(
                domain="unix",
                title="Password-based SSH authentication remains enabled",
                severity="medium",
                score_impact=10,
                description="Password-based remote access increases brute-force and credential stuffing exposure.",
                recommendation="Disable password authentication for SSH and require key-based or federated access.",
                nist_csf="PR.AC",
            )
        )

    if not _bool(unix.get("edr_installed")):
        findings.append(
            Finding(
                domain="unix",
                title="Endpoint detection coverage is incomplete on Unix systems",
                severity="high",
                score_impact=14,
                description="Insufficient endpoint telemetry reduces detection and triage effectiveness on critical systems.",
                recommendation="Deploy EDR or equivalent telemetry and align logging with incident response requirements.",
                nist_csf="DE.CM",
            )
        )

    patch_sla_days = unix.get("patch_sla_days", 999)
    if isinstance(patch_sla_days, (int, float)) and patch_sla_days > 30:
        findings.append(
            Finding(
                domain="unix",
                title="Unix patching cadence exceeds 30 days",
                severity="medium",
                score_impact=8,
                description="Delayed patching increases exposure to known vulnerabilities and operational risk.",
                recommendation="Reduce patch SLAs for internet-facing and business-critical Unix assets.",
                nist_csf="PR.IP",
            )
        )

    if not _bool(unix.get("sudo_logging")):
        findings.append(
            Finding(
                domain="unix",
                title="Sudo or privilege escalation logging is incomplete",
                severity="medium",
                score_impact=7,
                description="Administrative command history may not be consistently available for audit or response.",
                recommendation="Enable sudo logging, centralize audit trails, and protect log integrity.",
                nist_csf="DE.CM",
            )
        )

    return findings


def evaluate_devsecops(data: dict[str, Any]) -> list[Finding]:
    devsecops = data.get("devsecops", {})
    governance = data.get("governance", {})
    findings: list[Finding] = []

    if not _bool(devsecops.get("sast")):
        findings.append(
            Finding(
                domain="devsecops",
                title="SAST is not integrated into delivery workflows",
                severity="medium",
                score_impact=8,
                description="Code-level weaknesses may reach production without early detection in the SDLC.",
                recommendation="Integrate SAST into CI pipelines and define remediation SLAs for critical findings.",
                nist_csf="PR.IP",
            )
        )

    if not _bool(devsecops.get("secret_scanning")):
        findings.append(
            Finding(
                domain="devsecops",
                title="Secret scanning is not enforced",
                severity="high",
                score_impact=12,
                description="Credentials and tokens may be committed to source control without automated detection.",
                recommendation="Enable pre-commit and CI/CD secret scanning with revocation workflows.",
                nist_csf="PR.DS",
            )
        )

    if not _bool(devsecops.get("iac_scanning")):
        findings.append(
            Finding(
                domain="devsecops",
                title="Infrastructure-as-code scanning is not implemented",
                severity="medium",
                score_impact=9,
                description="Cloud and infrastructure misconfigurations may be introduced before deployment.",
                recommendation="Scan Terraform, CloudFormation, Kubernetes, or equivalent IaC templates before release.",
                nist_csf="PR.IP",
            )
        )

    if not _bool(devsecops.get("dependency_scanning")):
        findings.append(
            Finding(
                domain="devsecops",
                title="Dependency vulnerability scanning is incomplete",
                severity="medium",
                score_impact=9,
                description="Open-source component risk may remain unmanaged across application releases.",
                recommendation="Add software composition analysis and enforce upgrade policies for critical CVEs.",
                nist_csf="ID.RA",
            )
        )

    if not _bool(devsecops.get("exceptions_tracked")):
        findings.append(
            Finding(
                domain="devsecops",
                title="Security exceptions are not formally tracked",
                severity="medium",
                score_impact=7,
                description="Compensating controls and risk acceptance decisions may not be visible to governance stakeholders.",
                recommendation="Maintain a formal exception register with owners, expiry dates, and compensating controls.",
                nist_csf="ID.GV",
            )
        )

    if not _bool(governance.get("risk_register")):
        findings.append(
            Finding(
                domain="governance",
                title="Risk register is not actively maintained",
                severity="medium",
                score_impact=8,
                description="Security risks may not be consistently documented, assigned, and reviewed.",
                recommendation="Create a risk register tied to ownership, treatment plans, and governance review cycles.",
                nist_csf="ID.RM",
            )
        )

    if not _bool(governance.get("incident_tabletop_last_12_months")):
        findings.append(
            Finding(
                domain="governance",
                title="Incident response tabletop has not been conducted recently",
                severity="low",
                score_impact=5,
                description="Response coordination and escalation decision-making may be under-tested.",
                recommendation="Run a cross-functional tabletop exercise at least annually and track lessons learned.",
                nist_csf="RS.IM",
            )
        )

    if not _bool(governance.get("nist_csf_adopted")):
        findings.append(
            Finding(
                domain="governance",
                title="NIST CSF is not used as a common control framework",
                severity="low",
                score_impact=5,
                description="Security governance may lack a common language for maturity, prioritization, and reporting.",
                recommendation="Map controls and roadmap items to NIST CSF functions and categories.",
                nist_csf="ID.GV",
            )
        )

    return findings
