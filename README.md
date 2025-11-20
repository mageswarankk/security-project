# Security Analysis Agent

This project provides a lightweight pipeline to:
1. Clone a GitHub repository
2. Run Semgrep static analysis
3. Use an LLM‑based verifier (via Ollama) to classify findings
4. Produce JSON and Markdown security reports

## Usage

```bash
pip install -r requirements.txt

export GITHUB_TOKEN="..."
export OPENAI_API_KEY="..."   # if using LangChain agent

python agent_pipeline.py "https://github.com/owner/repo.git"
```

This will output:
- `analysis_report.json` — full structured findings
- `report.md` — human‑readable security report
