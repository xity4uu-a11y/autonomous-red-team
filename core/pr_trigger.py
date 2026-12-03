"""PR Trigger Simulator: collects Python files from a file path, directory, or git diff."""

from __future__ import annotations

import subprocess
from pathlib import Path

from core.schemas import PRContext

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    "node_modules",
    "build",
    "dist",
    "tests",
}


class PRTrigger:
    """Resolves target Python files simulating a Pull Request commit hook."""

    def __init__(self, workspace_root: str | Path | None = None) -> None:
        self.workspace_root = Path(workspace_root or Path.cwd()).resolve()

    def collect(
        self,
        target: str | None = None,
        git_diff_base: str | None = None,
    ) -> PRContext:
        branch, commit_sha = self._detect_git_metadata()

        if git_diff_base:
            files = self._collect_from_git_diff(git_diff_base)
            return PRContext(
                trigger_mode=f"git_diff:{git_diff_base}",
                target_input=git_diff_base,
                repo_root=str(self.workspace_root),
                branch=branch,
                commit_sha=commit_sha,
                files=files,
            )

        if not target:
            raise ValueError("Provide a file/directory target or --git-diff <base_ref>.")

        target_path = Path(target).resolve()
        if not target_path.exists():
            raise FileNotFoundError(f"Target path does not exist: {target}")

        if target_path.is_file():
            if target_path.suffix != ".py":
                raise ValueError(f"Phase 1 CLI audits Python (.py) files; got: {target_path.name}")
            files = [str(target_path)]
            mode = "local_file_pr_sim"
        else:
            files = self._collect_from_directory(target_path)
            mode = "local_dir_pr_sim"

        return PRContext(
            trigger_mode=mode,
            target_input=str(target_path),
            repo_root=str(self.workspace_root),
            branch=branch,
            commit_sha=commit_sha,
            files=files,
        )

    def _collect_from_directory(self, directory: Path) -> list[str]:
        collected: list[str] = []
        for path in sorted(directory.rglob("*.py")):
            if any(part in EXCLUDED_DIRS for part in path.parts):
                continue
            collected.append(str(path.resolve()))
        return collected

    def _collect_from_git_diff(self, base_ref: str) -> list[str]:
        proc = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", base_ref],
            cwd=str(self.workspace_root),
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(
                f"git diff against '{base_ref}' failed: {proc.stderr.strip()}"
            )
        files: list[str] = []
        for rel in proc.stdout.splitlines():
            rel = rel.strip()
            if not rel.endswith(".py"):
                continue
            candidate = (self.workspace_root / rel).resolve()
            if candidate.is_file():
                files.append(str(candidate))
        return sorted(files)

    def _detect_git_metadata(self) -> tuple[str, str]:
        try:
            branch_proc = subprocess.run(
                ["git", "rev-parse", "--abbrev-ref", "HEAD"],
                cwd=str(self.workspace_root),
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            sha_proc = subprocess.run(
                ["git", "rev-parse", "--short", "HEAD"],
                cwd=str(self.workspace_root),
                capture_output=True,
                text=True,
                timeout=3,
                check=False,
            )
            branch = branch_proc.stdout.strip() if branch_proc.returncode == 0 else "local-pr-sim"
            sha = sha_proc.stdout.strip() if sha_proc.returncode == 0 else "uncommitted"
            return branch or "local-pr-sim", sha or "uncommitted"
        except Exception:
            return "local-pr-sim", "uncommitted"
