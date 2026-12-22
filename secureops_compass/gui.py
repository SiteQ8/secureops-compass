from __future__ import annotations

from pathlib import Path

import streamlit as st
import yaml

from secureops_compass.engine import assess, parse_inventory
from secureops_compass.renderers import by_severity, render_html, render_json, render_markdown, summary
from secureops_compass.rules import DOMAINS, RULES

SAMPLE = Path(__file__).resolve().parent.parent / "examples" / "sample_inventory.yml"


def sample_text() -> str:
    return SAMPLE.read_text(encoding="utf-8") if SAMPLE.exists() else ""


def show_answers() -> None:
    st.subheader("The answers")
    uploaded = st.file_uploader("Open an inventory", type=["yml", "yaml"])
    text = uploaded.getvalue().decode("utf-8") if uploaded else sample_text()
    text = st.text_area("Or change the sample", value=text, height=520)
    if st.button("Assess", type="primary"):
        try:
            # kept in the session, so the result stays on the page after a download
            st.session_state["result"] = assess(parse_inventory(text))
        except (ValueError, yaml.YAMLError) as error:
            st.session_state.pop("result", None)
            st.error(f"The inventory cannot be read: {error}")


def show_result() -> None:
    result = st.session_state.get("result")
    if not result:
        st.subheader("The result")
        st.write("Press Assess, and the score and the gaps appear here.")
        return
    st.subheader(result["organization"].get("name") or "Unnamed organisation")
    st.metric("Score out of 100", result["overall_score"])
    st.write(summary(result))
    for domain, score in result["domain_scores"].items():
        st.progress(score / 100, text=f"{DOMAINS[domain]}: {score}")
    for name, label, render, mime in (
        ("report.html", "Save the report as HTML", render_html, "text/html"),
        ("report.md", "Save it as Markdown", render_markdown, "text/markdown"),
        ("report.json", "Save it as JSON", render_json, "application/json"),
    ):
        st.download_button(label, data=render(result), file_name=name, mime=mime)
    for gap in by_severity(result):
        with st.expander(f"{gap['severity'].title()}: {gap['title']}"):
            st.write(gap["description"])
            st.write(gap["recommendation"])
            st.caption(f"{DOMAINS[gap['domain']]}, NIST CSF {gap['nist_csf']}")


def show_questions() -> None:
    for domain, name in DOMAINS.items():
        st.subheader(name)
        for rule in (rule for rule in RULES if rule.domain == domain):
            st.markdown(f"`{rule.key}`  \n{rule.question}")


def render_app() -> None:
    st.set_page_config(page_title="SecureOps Compass", layout="wide")
    st.title("SecureOps Compass")
    st.write(
        f"{len(RULES)} questions about how an organisation is protected. Answer them on the left, "
        "and read the score, the gaps and what to do about each on the right."
    )
    assess_tab, questions_tab = st.tabs(["Assess", "The questions"])
    with assess_tab:
        answers, result = st.columns(2, gap="large")
        with answers:
            show_answers()
        with result:
            show_result()
    with questions_tab:
        show_questions()


if __name__ == "__main__":  # pragma: no cover
    render_app()
