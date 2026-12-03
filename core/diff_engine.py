"""Git-formatted unified diff engine and blast-radius calculator."""

from __future__ import annotations

import difflib
from pathlib import Path


class DiffEngine:
    """Produces clean git-compatible unified diffs and change statistics."""

    @staticmethod
    def generate_git_diff(
        original_code: str,
        patched_code: str,
        file_path: str,
    ) -> tuple[str, int, int, float]:
        """Return (unified_diff_text, lines_added, lines_removed, blast_radius_pct)."""
        rel_path = Path(file_path).as_posix().lstrip("./")
        orig_lines = original_code.splitlines(keepends=True)
        patched_lines = patched_code.splitlines(keepends=True)

        body = list(
            difflib.unified_diff(
                orig_lines,
                patched_lines,
                fromfile=f"a/{rel_path}",
                tofile=f"b/{rel_path}",
                n=3,
            )
        )

        if not body:
            return "", 0, 0, 0.0

        header = [f"diff --git a/{rel_path} b/{rel_path}\n"]
        diff_text = "".join(header + body)

        lines_added = sum(
            1 for line in body if line.startswith("+") and not line.startswith("+++")
        )
        lines_removed = sum(
            1 for line in body if line.startswith("-") and not line.startswith("---")
        )

        total_orig = max(len(orig_lines), 1)
        blast_radius_pct = min(100.0, ((lines_added + lines_removed) / total_orig) * 100.0)
        return diff_text, lines_added, lines_removed, blast_radius_pct

    @staticmethod
    def colorize_diff(diff_text: str, use_color: bool = True) -> str:
        """Apply ANSI coloring for readable terminal diffs."""
        if not use_color or not diff_text:
            return diff_text

        RESET = "\033[0m"
        RED = "\033[31m"
        GREEN = "\033[32m"
        CYAN = "\033[36m"
        BOLD = "\033[1m"

        colored: list[str] = []
        for line in diff_text.splitlines():
            if line.startswith("diff --git") or line.startswith("---") or line.startswith("+++"):
                colored.append(f"{BOLD}{line}{RESET}")
            elif line.startswith("@@"):
                colored.append(f"{CYAN}{line}{RESET}")
            elif line.startswith("+"):
                colored.append(f"{GREEN}{line}{RESET}")
            elif line.startswith("-"):
                colored.append(f"{RED}{line}{RESET}")
            else:
                colored.append(line)
        return "\n".join(colored)
