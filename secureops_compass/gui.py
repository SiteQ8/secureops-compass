from __future__ import annotations

from pathlib import Path
from typing import Any

import streamlit as st
import yaml

from secureops_compass.engine import assess, load_inventory

SAMPLE_PATH = Path(__file__).resolve().parent.parent / "examples" / "sample_inventory.yml"

DOMAIN_EXPLAINERS = {
    "network": "Segmentation, east-west controls, administrative isolation, and Zero Trust maturity.",
    "identity": "Central identity, MFA coverage, access reviews, break-glass controls, and provider hygiene.",
    "pam": "JIT access, vaulted credentials, session recording, and separation of admin identities.",
    "unix": "SSH hardening, password policy, EDR deployment, patch cadence, and sudo logging.",
    "devsecops": "SAST, dependency scanning, IaC checks, secrets detection, exception handling, and governance.",
    "governance": "Risk register usage, tabletop exercises, and NIST CSF alignment.",
}


def _load_sample_text() -> str:
    return SAMPLE_PATH.read_text(encoding="utf-8")


def _severity_icon(severity: str) -> str:
    return {
        "critical": "🔴",
        "high": "🟠",
        "medium": "🟡",
        "low": "🔵",
    }.get(str(severity).lower(), "⚪")



def render_app() -> None:
    st.set_page_config(
        page_title="SecureOps Compass",
        page_icon="🛡️",
        layout="wide",
        initial_sidebar_state="expanded",
    )

    st.title("🛡️ SecureOps Compass")
    st.caption(
        "Security posture assessment for Zero Trust, network segmentation, IAM/PAM, Unix hardening, DevSecOps, and NIST CSF reporting."
    )

    with st.sidebar:
        st.header("How this helps")
        st.write(
            "Use SecureOps Compass to explain the assessment scope to stakeholders, test a target environment from YAML input, and generate a concise risk report."
        )
        st.subheader("Assessment domains")
        for domain, text in DOMAIN_EXPLAINERS.items():
            st.markdown(f"**{domain.title()}** — {text}")

    col1, col2, col3 = st.columns(3)
    col1.metric("Assessment domains", 6)
    col2.metric("Output formats", 2)
    col3.metric("Mapped framework", "NIST CSF")

    st.divider()

    tab1, tab2, tab3 = st.tabs(["Overview", "Run assessment", "Sample YAML"])

    with tab1:
        st.subheader("What the tool does")
        st.markdown(
            """
            SecureOps Compass is designed for consulting-style control reviews. It transforms a simple inventory
            into stakeholder-ready output with posture scoring, prioritized findings, and remediation guidance.
            """
        )
        cards = st.columns(2)
        for idx, (domain, text) in enumerate(DOMAIN_EXPLAINERS.items()):
            with cards[idx % 2]:
                with st.container(border=True):
                    st.markdown(f"### {domain.title()}")
                    st.write(text)

    with tab2:
        st.subheader("Upload or edit an inventory")
        uploaded = st.file_uploader("Upload a YAML inventory", type=["yml", "yaml"])
        inventory_text = uploaded.getvalue().decode("utf-8") if uploaded else _load_sample_text()
        inventory_text = st.text_area("Inventory YAML", value=inventory_text, height=340)

        if st.button("Run assessment", type="primary"):
            try:
                inventory = yaml.safe_load(inventory_text) or {}
                if not isinstance(inventory, dict):
                    raise ValueError("Inventory must be a YAML object at the top level.")
                result = assess(inventory)
            except Exception as exc:  # pragma: no cover - handled by Streamlit runtime
                st.error(f"Assessment failed: {exc}")
            else:
                st.success("Assessment complete")
                org_name = result.get("organization", {}).get("name", "Unknown Organization")
                st.markdown(f"### Results for {org_name}")
                m1, m2, m3 = st.columns(3)
                m1.metric("Overall score", f"{result['overall_score']}/100")
                m2.metric("Total findings", result["total_findings"])
                m3.metric("Domains reviewed", len(result.get("domain_scores", {})))

                st.markdown("#### Domain scores")
                score_rows = [
                    {"Domain": domain.title(), "Score": score}
                    for domain, score in result.get("domain_scores", {}).items()
                ]
                st.dataframe(score_rows, use_container_width=True, hide_index=True)

                st.markdown("#### Findings")
                findings = result.get("findings", {})
                if not findings:
                    st.info("No material findings were identified from the supplied inventory.")
                for domain, entries in findings.items():
                    with st.expander(f"{domain.title()} ({len(entries)})", expanded=(domain == "network")):
                        for entry in entries:
                            st.markdown(
                                f"**{_severity_icon(entry['severity'])} {entry['title']}**  \n"
                                f"Severity: `{entry['severity']}` | NIST CSF: `{entry['nist_csf']}`"
                            )
                            st.write(entry["description"])
                            st.caption(f"Recommendation: {entry['recommendation']}")
                            st.markdown("---")

                st.download_button(
                    "Download JSON report",
                    data=__import__("json").dumps(result, indent=2),
                    file_name="secureops-compass-report.json",
                    mime="application/json",
                )

    with tab3:
        st.subheader("Sample inventory")
        st.code(_load_sample_text(), language="yaml")


if __name__ == "__main__":  # pragma: no cover - manual entrypoint
    render_app()
