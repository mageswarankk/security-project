# repo_fetcher.py
import os
import shutil
import subprocess
import tempfile
from pathlib import Path
from typing import Optional
import requests


class RepoFetcher:
    def __init__(self, github_token: Optional[str] = None):
        self.github_token = github_token or os.getenv("GITHUB_TOKEN")

    def _headers(self):
        headers = {"Accept": "application/vnd.github+json"}
        if self.github_token:
            headers["Authorization"] = f"Bearer {self.github_token}"
        return headers

    def clone_with_git(self, repo_url: str, dest_dir: Optional[str] = None) -> str:
        """
        Clone a repo with `git clone` into dest_dir (or temp dir).
        Returns: path to cloned repo root.
        """
        dest_dir = dest_dir or tempfile.mkdtemp(prefix="repo_clone_")
        subprocess.run(
            ["git", "clone", "--depth", "1", repo_url, dest_dir],
            check=True,
        )
        return dest_dir

    def download_archive(self, owner: str, name: str, ref: str = "main",
                         dest_dir: Optional[str] = None) -> str:
        """
        Download a GitHub repo as a zip archive via GitHub API and unpack it.
        Returns: path to repo root directory.
        """
        dest_dir = Path(dest_dir or tempfile.mkdtemp(prefix="repo_dl_"))
        url = f"https://api.github.com/repos/{owner}/{name}/zipball/{ref}"
        resp = requests.get(url, headers=self._headers(), stream=True)
        resp.raise_for_status()

        zip_path = dest_dir / "repo.zip"
        with open(zip_path, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                f.write(chunk)

        shutil.unpack_archive(str(zip_path), str(dest_dir))
        # GitHub zipballs unpack into a single top-level folder
        subdirs = [p for p in dest_dir.iterdir() if p.is_dir()]
        if not subdirs:
            raise RuntimeError("No repo directory found after unpacking archive")
        return str(subdirs[0])
