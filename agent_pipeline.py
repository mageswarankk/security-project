# agent_pipeline.py
from typing import List, Dict, Any
from repo_fetcher import RepoFetcher
from semgrep_runner import SemgrepRunner
from llm_verifier import LLMVerifier, VerifiedFinding
from render_report import render as render_markdown
import sys
import json
from dataclasses import asdict


class SecurityAnalysisAgent:
    def __init__(
        self,
        github_token: str | None = None,
        model: str = "llama3.1",
        semgrep_configs: list[str] = None,
    ):
        self.fetcher = RepoFetcher(github_token)
        self.semgrep = SemgrepRunner()
        self.verifier = LLMVerifier(model=model)

        if semgrep_configs is None:
            # broad rule coverage
            semgrep_configs = [
                "p/ci",
                "p/c",
                "p/security-audit",
                "p/secrets",
                "p/docker",
                "p/php",
                "p/owasp-top-ten",
            ]

        self.semgrep_configs = semgrep_configs

    def analyze_repo(
        self,
        repo_url: str,
        max_findings: int = 50
    ) -> Dict[str, Any]:
        # 1. Fetch repo
        repo_path = self.fetcher.clone_with_git(repo_url)

        # 2. Run Semgrep
        semgrep_json = self.semgrep.run(repo_path, configs=self.semgrep_configs)


        # 3. LLM verification
        verified_findings: List[VerifiedFinding] = self.verifier.verify_semgrep_output(
            repo_root=repo_path,
            semgrep_json=semgrep_json,
            max_findings=max_findings,
        )

        # 4. Summarize result
        summary = {
            "true_positive": [],
            "likely_false_positive": [],
            "uncertain": [],
        }
        for vf in verified_findings:
            summary[vf.classification].append(vf)

        summarizable = {
            "repo_url": repo_url,
            "semgrep_raw": semgrep_json,  # optional, can drop if too large
            "verified_findings": [asdict(v) for v in verified_findings],
            "stats": {
                "total_semgrep_results": len(semgrep_json.get("results", [])),
                "verified_true_positive": len(summary["true_positive"]),
                "verified_likely_false_positive": len(summary["likely_false_positive"]),
                "verified_uncertain": len(summary["uncertain"]),
            },
        }
        return summarizable



if __name__ == "__main__":
    agent = SecurityAnalysisAgent()

    if len(sys.argv) < 2:
        print("Usage: python agent_pipeline.py <github_repo_url>")
        sys.exit(1)

    repo_url = sys.argv[1]
    print(f"[+] Analyzing repo: {repo_url}")

    # Run the analysis
    report = agent.analyze_repo(repo_url)

    # 1. Write JSON
    with open("analysis_report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)
    print("[+] JSON report saved to analysis_report.json")

    # 2. Generate Markdown using render_report.py
    md = render_markdown(report)
    with open("report.md", "w", encoding="utf-8") as f:
        f.write(md)
    print("[+] Markdown report saved to report.md")
