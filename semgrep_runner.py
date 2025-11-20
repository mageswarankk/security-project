# semgrep_runner.py
import json
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


class SemgrepRunner:
    def __init__(self, semgrep_path: str = "semgrep"):
        self.semgrep_path = semgrep_path

    def run(
        self,
        repo_path: str,
        configs=None,
        include: Optional[List[str]] = None,
        exclude: Optional[List[str]] = None,
    ) -> Dict[str, Any]:

        if configs is None:
            configs = ["p/ci"]

        # Build command
        cmd = [self.semgrep_path, "scan", "--json"]

        for cfg in configs:
            cmd.extend(["--config", cfg])

        if include:
            for pattern in include:
                cmd.extend(["--include", pattern])

        if exclude:
            for pattern in exclude:
                cmd.extend(["--exclude", pattern])

        cmd.append(repo_path)

        proc = subprocess.run(
            cmd, capture_output=True, text=True, check=False
        )

        if proc.returncode not in (0, 1):
            raise RuntimeError(
                f"Semgrep failed with code {proc.returncode}:\n\n"
                f"STDERR:\n{proc.stderr}\n\nSTDOUT:\n{proc.stdout}"
            )

        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            raise RuntimeError(f"Failed to parse Semgrep JSON output.")

        return data