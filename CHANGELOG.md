# Changelog

## Unreleased

- The report can be one HTML page, to send or to print, with the gaps in one list and the worst first
- `secureops-compass questions` lists the questions and their names in the inventory
- The references moved from NIST CSF 1.1 to the outcomes of NIST CSF 2.0
- A missing second factor for administrators counts under identity, and no longer under the network
- An empty section in the inventory no longer stops the assessment, and an answer for `patch_sla_days` that is not a number counts as a gap
- In the browser, the result stays on the page after a report is saved
- The questions, reasons and advice are written again in plain words
- The drawings that stood in for screenshots are gone
- A page that shows the gaps as holes in an umbrella, each as large as its points, and ten seconds of the tool at work

## 0.2.0, 8 March 2026

- A Streamlit page to run an assessment in the browser
- Security checks and weekly dependency updates on GitHub

## 0.1.0, 8 March 2026

- The first assessment from a YAML inventory, with a score for each area
- Reports in Markdown and JSON
