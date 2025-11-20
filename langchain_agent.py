# langchain_agent.py
from langchain.tools import tool
from langchain_openai import ChatOpenAI
from langchain.agents import create_tool_calling_agent, AgentExecutor
from semgrep_runner import SemgrepRunner
from repo_fetcher import RepoFetcher
from llm_verifier import LLMVerifier


fetcher = RepoFetcher()
semgrep = SemgrepRunner()
verifier = LLMVerifier()


@tool
def fetch_repo_tool(repo_url: str) -> str:
    """Clone a GitHub repo and return local path."""
    return fetcher.clone_with_git(repo_url)


@tool
def run_semgrep_tool(input: dict) -> dict:
    """
    Run Semgrep on a repo.
    input: {"repo_path": "...", "config": "p/ci"}
    """
    repo_path = input["repo_path"]
    config = input.get("config", "p/ci")
    return semgrep.run(repo_path, config=config)


@tool
def verify_semgrep_tool(input: dict) -> list:
    """
    Verify Semgrep results using LLM.
    input: {"repo_path": "...", "semgrep_json": {...}, "max_findings": 50}
    """
    repo_path = input["repo_path"]
    semgrep_json = input["semgrep_json"]
    max_findings = input.get("max_findings", 50)
    results = verifier.verify_semgrep_output(repo_path, semgrep_json, max_findings)
    return [asdict(r) for r in results]


llm = ChatOpenAI(model="gpt-5.1-mini")

tools = [fetch_repo_tool, run_semgrep_tool, verify_semgrep_tool]
system_prompt = """You are a security assistant that analyzes GitHub repositories.
Given a repo URL, you will:
1. Clone the repository.
2. Run Semgrep static analysis.
3. Use verification to separate true positives from false positives.
Then you will produce a concise, prioritized security report.
"""

agent = create_tool_calling_agent(llm, tools, system_prompt)
executor = AgentExecutor(agent=agent, tools=tools, verbose=True)


def analyze_with_agent(repo_url: str):
    result = executor.invoke(
        {"input": f"Analyze the security of this GitHub repo: {repo_url}"}
    )
    return result["output"]
