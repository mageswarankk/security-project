# Security Analysis Agent

This repository provides an automated pipeline that:
1. Clones a GitHub repository
2. Runs Semgrep static analysis
3. Uses an LLM (via Ollama) to verify whether findings are real vulnerabilities
4. Produces:
   - `analysis_report.json`
   - `report.md` (human-readable Markdown summary)

---

## 📦 Installation

### 1. Install Python dependencies

```bash
pip install -r requirements.txt
```

### 2. Install Semgrep

Follow instructions: https://semgrep.dev/docs/getting-started/

```bash
pip install semgrep
```

### 3. Install Ollama (required for LLM verification)

https://ollama.ai

Example install:

```bash
curl -fsSL https://ollama.com/install.sh | sh
```

Pull at least one model used by the project:

```bash
ollama pull llama3.1
```

---

## 🔐 Optional Environment Variables

You may export a GitHub token to avoid API rate limits:

```bash
export GITHUB_TOKEN="ghp_...."
```

---

## 🚀 Usage

### Run the full pipeline:

```bash
python agent_pipeline.py https://github.com/psf/requests.git
```

Output:

```
[+] JSON report saved to analysis_report.json
[+] Markdown report saved to report.md
```

### Render Markdown from an existing JSON report:

```bash
python render_report.py analysis_report.json > report.md
```

---

## 📁 Project Structure

```
repo_fetcher.py
semgrep_runner.py
agent_pipeline.py
langchain_agent.py
llm_verifier.py
render_report.py
```

---

## 🧩 Running via LangChain Agent (optional)

```python
from langchain_agent import analyze_with_agent

result = analyze_with_agent("https://github.com/psf/requests.git")
print(result)
```

---

## 📜 Output Files

- **analysis_report.json**  
  Raw Semgrep results + LLM-verified classifications.

- **report.md**  
  Human-readable prioritized vulnerability report.

---

## 🛠 Troubleshooting

### Ollama not found  
Ensure it’s installed and on PATH:

```bash
ollama --version
```

### Semgrep failing  
Run manually:

```bash
semgrep scan --config p/ci .
```

---

## 📄 License

MIT License
