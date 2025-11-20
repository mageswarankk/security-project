#!/usr/bin/env python
import json
import sys
from collections import defaultdict
from pathlib import Path

SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

def load_report(path: str) -> dict:
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def severity_key(sev: str) -> int:
    sev = (sev or "").upper()
    try:
        return SEVERITY_ORDER.index(sev)
    except ValueError:
        return len(SEVERITY_ORDER)

def render(report: dict) -> str:
    repo_url = report.get("repo_url", "<unknown repo>")
    stats = report.get("stats", {})
    findings = report.get("verified_findings", [])

    # Group by classification
    by_class = defaultdict(list)
    for f in findings:
        by_class[f.get("classification", "uncertain")].append(f)

    # Sort within each class by LLM severity, then file/line
    for cls in by_class:
        by_class[cls].sort(
            key=lambda f: (
                severity_key(f.get("llm_severity", "")),
                f.get("file_path", ""),
                f.get("start_line", 0),
            )
        )

    out = []

    # Header
    out.append(f"# Security Analysis Report\n")
    out.append(f"**Repository:** `{repo_url}`\n")
    out.append("## Summary\n")
    out.append("```text")
    for k, v in stats.items():
        out.append(f"{k}: {v}")
    out.append("```\n")

    def section_for(cls_name: str, title: str, desc: str):
        items = by_class.get(cls_name, [])
        if not items:
            return
        out.append(f"## {title}\n")
        out.append(desc + "\n")
        for f in items:
            file_path = f.get("file_path", "?")
            start = f.get("start_line", 0)
            end = f.get("end_line", 0)
            rule_id = f.get("rule_id", "")
            semgrep_sev = f.get("severity", "")
            llm_sev = f.get("llm_severity", "")
            verdict = f.get("llm_verdict", "").strip()
            explanation = f.get("llm_explanation", "").strip()
            fix = f.get("llm_fix_suggestion", "").strip()
            semgrep_msg = f.get("semgrep_message", "").strip()

            out.append(f"### `{file_path}`:{start}-{end}\n")
            out.append(f"- **Rule:** `{rule_id}`")
            out.append(f"- **Semgrep severity:** `{semgrep_sev}`")
            out.append(f"- **LLM severity:** `{llm_sev}`")
            out.append(f"- **Classification:** `{cls_name}`\n")
            if semgrep_msg:
                out.append(f"**Semgrep message:**\n> {semgrep_msg}\n")
            if verdict:
                out.append(f"**LLM verdict:**\n> {verdict}\n")
            if explanation:
                out.append(f"**Explanation:**\n> {explanation}\n")
            if fix:
                out.append(f"**Suggested fix:**\n```text\n{fix}\n```\n")

    section_for(
        "true_positive",
        "Likely Real Issues",
        "These findings are likely real security problems and should be prioritized.",
    )

    section_for(
        "uncertain",
        "Uncertain / Needs Manual Review",
        "These findings could not be confidently classified; review them manually.",
    )

    section_for(
        "likely_false_positive",
        "Likely False Positives",
        "These findings look benign given the surrounding code, but keep them in mind.",
    )

    return "\n".join(out)

def main():
    if len(sys.argv) < 2:
        print("Usage: python render_report.py analysis_report.json", file=sys.stderr)
        sys.exit(1)

    report_path = sys.argv[1]
    report = load_report(report_path)
    md = render(report)
    print(md)

if __name__ == "__main__":
    main()
