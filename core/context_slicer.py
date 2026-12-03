"""Cross-file 2-hop AST context slicer for bounded LLM token budgets.

Resolves local module imports referenced by a PR-modified Python file and extracts
symbol signatures + auth/helper definitions without dumping an entire monorepo.
"""

from __future__ import annotations

import ast
from dataclasses import dataclass
from pathlib import Path


@dataclass(slots=True)
class ContextSlice:
    related_files: list[str]
    excerpt: str
    char_count: int


class ContextSlicer:
    """Extracts bounded cross-file symbol context around a target Python file."""

    def __init__(self, workspace_root: str | Path, max_chars: int = 12000) -> None:
        self.workspace_root = Path(workspace_root).resolve()
        self.max_chars = max_chars

    def build_slice(self, target_file: str | Path, source_code: str) -> ContextSlice:
        try:
            tree = ast.parse(source_code)
        except SyntaxError:
            return ContextSlice(related_files=[], excerpt="", char_count=0)

        imported_modules: set[str] = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported_modules.add(alias.name)
            elif isinstance(node, ast.ImportFrom) and node.module:
                imported_modules.add(node.module)

        related: list[str] = []
        blocks: list[str] = []
        total_chars = 0

        for mod in sorted(imported_modules):
            candidate = self._resolve_local_module(mod)
            if candidate is None or candidate.resolve() == Path(target_file).resolve():
                continue

            summary = self._summarize_module_signatures(candidate)
            if not summary:
                continue

            if total_chars + len(summary) > self.max_chars:
                break

            rel = candidate.relative_to(self.workspace_root).as_posix()
            related.append(rel)
            blocks.append(f"# Cross-file context: {rel}\n{summary}")
            total_chars += len(summary)

        excerpt = "\n\n".join(blocks)
        return ContextSlice(
            related_files=related,
            excerpt=excerpt,
            char_count=len(excerpt),
        )

    def _resolve_local_module(self, dotted_module: str) -> Path | None:
        parts = dotted_module.split(".")
        direct = self.workspace_root.joinpath(*parts).with_suffix(".py")
        if direct.is_file():
            return direct
        pkg_init = self.workspace_root.joinpath(*parts, "__init__.py")
        if pkg_init.is_file():
            return pkg_init
        return None

    @staticmethod
    def _summarize_module_signatures(path: Path) -> str:
        try:
            src = path.read_text(encoding="utf-8")
            tree = ast.parse(src)
        except Exception:
            return ""

        sigs: list[str] = []
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                args = ", ".join(a.arg for a in node.args.args)
                prefix = "async def" if isinstance(node, ast.AsyncFunctionDef) else "def"
                doc = ast.get_docstring(node) or ""
                first_doc = f"  # {doc.splitlines()[0]}" if doc else ""
                sigs.append(f"{prefix} {node.name}({args}): ...{first_doc}")
            elif isinstance(node, ast.ClassDef):
                methods = [
                    n.name
                    for n in node.body
                    if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                ]
                sigs.append(f"class {node.name}: methods={methods[:8]}")
        return "\n".join(sigs)
