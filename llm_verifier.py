# llm_verifier.py
import json
import subprocess
import textwrap
from dataclasses import dataclass, asdict
from pathlib import Path
from typing import Any, Dict, List


@dataclass
class VerifiedFinding:
    rule_id: str
    check_id: str
    file_path: str
    start_line: int
    end_line: int
    severity: str
    semgrep_message: str
    llm_verdict: str
    llm_severity: str
    llm_explanation: str
    llm_fix_suggestion: str
    classification: str  # "true_positive", "likely_false_positive", "uncertain"


class LLMVerifier:
    """
    LLM verifier that uses a *local* Ollama model instead of OpenAI API.

    It calls:
        ollama run <model> "<prompt>"
    and expects JSON output as instructed in the prompt.
    """

    def __init__(self, model: str = "llama3.1"):
        self.model = model

    # ---------------------------
    # Helpers
    # ---------------------------

    def _read_snippet(
        self,
        repo_root: str,
        path: str,
        start_line: int,
        end_line: int,
        padding: int = 5,
    ) -> str:
        file_path = Path(repo_root) / path
        if not file_path.exists():
            return ""
        lines = file_path.read_text(encoding="utf-8", errors="ignore").splitlines()
        s = max(1, start_line - padding)
        e = min(len(lines), end_line + padding)
        snippet = "\n".join(f"{i+1:4}: {line}" for i, line in enumerate(lines[s - 1 : e]))
        return snippet

    def _run_ollama(self, prompt: str) -> str:
        """
        Call Ollama with the configured model and return the raw stdout string.
        """
        try:
            result = subprocess.run(
                ["ollama", "run", self.model],
                input=prompt,
                text=True,
                capture_output=True,
                check=True,
            )
        except FileNotFoundError:
            raise RuntimeError(
                "ollama binary not found. Make sure Ollama is installed and on PATH."
            )
        except subprocess.CalledProcessError as e:
            raise RuntimeError(
                f"Ollama call failed (exit {e.returncode}): {e.stderr[:500]}"
            )

        return result.stdout.strip()

    def _parse_json_loose(self, text: str) -> Dict[str, Any]:
        """
        Try to parse JSON from the model output.
        If it fails, wrap it into a default 'uncertain' structure.
        """
        # Try a direct parse first
        try:
            return json.loads(text)
        except Exception:
            pass

        # Try to find a JSON object between first '{' and last '}'
        try:
            start = text.index("{")
            end = text.rindex("}") + 1
            candidate = text[start:end]
            return json.loads(candidate)
        except Exception:
            # Give up; return a default structure embedding the raw text
            return {
                "classification": "uncertain",
                "llm_severity": "INFO",
                "llm_explanation": text[:4000],
                "llm_fix_suggestion": "",
                "llm_verdict": "Could not parse structured JSON; see explanation.",
            }

    # ---------------------------
    # Main API
    # ---------------------------

    def verify_semgrep_output(
        self,
        repo_root: str,
        semgrep_json: Dict[str, Any],
        max_findings: int = 50,
    ) -> List[VerifiedFinding]:
        findings = semgrep_json.get("results", [])
        verified: List[VerifiedFinding] = []

        for result in findings[:max_findings]:
            check_id = result.get("check_id", "")
            extra = result.get("extra", {})
            rule_id = extra.get("rule_id", check_id)
            severity = extra.get("severity", "INFO")
            message = extra.get("message", "")
            path = result.get("path", "")
            start = result.get("start", {}).get("line", 0)
            end = result.get("end", {}).get("line", start)

            snippet = self._read_snippet(repo_root, path, start, end)

            system_prompt = """You are a security code reviewer.
You are given a static analysis finding (from Semgrep) and the relevant code snippet.
You must determine whether it is a likely true vulnerability or a false positive.
Respond ONLY with a single valid JSON object and nothing else.
"""

            user_prompt = textwrap.dedent(
                f"""
                Static analysis finding (Semgrep):

                - Rule ID: {rule_id}
                - Check ID: {check_id}
                - Severity: {severity}
                - Message: {message}
                - File: {path}
                - Location: lines {start}-{end}

                Code snippet (with line numbers):

                ```text
                {snippet}
                ```

                Task:
                1. Decide if this is a likely REAL issue or a false positive, given the code.
                2. If real, describe the security impact and a concise fix.
                3. If false positive or uncertain, explain why.

                Respond in JSON with the following keys:
                - "classification": "true_positive" | "likely_false_positive" | "uncertain"
                - "llm_severity": one of "CRITICAL","HIGH","MEDIUM","LOW","INFO"
                - "llm_explanation": short explanation
                - "llm_fix_suggestion": concrete fix suggestion (or "" if N/A)
                - "llm_verdict": one-sentence summary.
                """
            )

            full_prompt = system_prompt + "\n\n" + user_prompt

            raw_output = self._run_ollama(full_prompt)
            parsed = self._parse_json_loose(raw_output)

            vf = VerifiedFinding(
                rule_id=rule_id,
                check_id=check_id,
                file_path=path,
                start_line=start,
                end_line=end,
                severity=severity,
                semgrep_message=message,
                llm_verdict=parsed.get("llm_verdict", ""),
                llm_severity=parsed.get("llm_severity", "INFO"),
                llm_explanation=parsed.get("llm_explanation", ""),
                llm_fix_suggestion=parsed.get("llm_fix_suggestion", ""),
                classification=parsed.get("classification", "uncertain"),
            )
            verified.append(vf)

        return verified
