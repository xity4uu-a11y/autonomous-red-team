"""Multi-Agent Core: RedAgent (Auditor), BlueAgent (Self-Healing Patcher), and LLMRouter.

Phase 1 ships with:
- Structured production prompt templates (Red & Blue)
- Deterministic `MockLLMProvider` (zero API keys required, AST-grounded)
- Ready-to-use stdlib adapters for local Ollama, OpenAI, and Anthropic frontier models
"""

from __future__ import annotations

import ast
import hashlib
import json
import os
import re
import urllib.error
import urllib.request
from abc import ABC, abstractmethod
from dataclasses import dataclass
from typing import Any

from core.ast_analyzer import ASTAnalyzer, SymbolSummary
from core.diff_engine import DiffEngine
from core.schemas import (
    ASTSignal,
    BluePatchResult,
    RedAuditReport,
    Vulnerability,
    VulnerabilityCategory,
)

# ---------------------------------------------------------------------------
# Production Prompt Templates (Structured for Frontier & Local Coding Models)
# ---------------------------------------------------------------------------

RED_AGENT_SYSTEM_PROMPT = """You are AEGIS-RED, an autonomous enterprise application-security auditor (ARTEX paradigm) specializing in AI-generated code review at Pull Request time.

MISSION:
Identify exploitable security vulnerabilities and subtle business-logic flaws commonly introduced by AI coding assistants (Copilot, Cursor, autonomous coding agents). Ignore stylistic nitpicks. Focus on:
1. Cross-file / function-level Broken Object Level Authorization (BOLA / IDOR) and missing tenant/role checks.
2. Injection flaws (SQLi via f-strings/concatenation, command injection via shell=True).
3. Hardcoded cloud/API secrets, tokens, and default credentials.
4. Insecure deserialization (`pickle.loads`, `yaml.load` without SafeLoader, `eval`/`exec`).
5. Weak cryptography (unsalted MD5/SHA1 for passwords/auth tokens) and insecure/hallucinated dependencies.

OUTPUT CONTRACT:
Respond ONLY with valid JSON matching this exact schema (no markdown fences):
{
  "summary": "<one-sentence executive security summary>",
  "vulnerabilities": [
    {
      "id": "VULN-001",
      "title": "<concise vulnerability title>",
      "category": "<SQL_INJECTION|HARDCODED_SECRET|BROKEN_ACCESS_CONTROL|INSECURE_DESERIALIZATION|COMMAND_INJECTION|WEAK_CRYPTOGRAPHY|INSECURE_DEPENDENCY|BUSINESS_LOGIC_FLAW>",
      "severity": "<CRITICAL|HIGH|MEDIUM|LOW>",
      "cwe": "CWE-XXX",
      "file_path": "<target path>",
      "line_start": 1,
      "line_end": 1,
      "symbol": "<function or variable name>",
      "ai_smell_signature": "<why LLMs commonly generate this bug>",
      "description": "<precise technical root cause>",
      "attack_vector": "<step-by-step exploit path>",
      "poc_payload": "<concrete exploit payload or call>",
      "remediation_guidance": "<minimal secure code change preserving API compatibility>",
      "confidence": 0.95
    }
  ]
}"""

RED_AGENT_USER_TEMPLATE = """Audit the following Python Pull Request file.

TARGET_FILE: {file_path}

DETERMINISTIC_AST_SIGNALS (Tier-0 pre-analysis hints):
{ast_signals_json}

EXTRACTED_SYMBOLS:
{symbols_json}

SOURCE_CODE (with 1-based line numbers):
```python
{numbered_source}
```

Return ONLY the strict JSON audit object."""

BLUE_AGENT_SYSTEM_PROMPT = """You are AEGIS-BLUE, an autonomous self-healing security engineer.

MISSION:
Remediate EVERY vulnerability reported by AEGIS-RED with surgical, minimal, production-ready code edits.

HARD CONSTRAINTS:
1. Preserve all existing public function names, parameter lists, and return contracts for legitimate callers.
2. Do NOT introduce unapproved third-party packages; prefer Python standard library primitives (`os.environ`, parameterized sqlite/DB bindings, `json`, `hashlib.pbkdf2_hmac`, `secrets`, `PermissionError`).
3. Eliminate every CRITICAL and HIGH vulnerability completely.
4. Ensure resulting code passes `ast.parse`, `py_compile`, exploit neutralization probes, and legitimate regression tests.

OUTPUT CONTRACT:
Respond ONLY with valid JSON (no markdown fences):
{
  "addressed_vuln_ids": ["VULN-001"],
  "patch_rationale": "<concise explanation of security fixes>",
  "patched_code": "<complete updated Python source file>"
}"""

BLUE_AGENT_USER_TEMPLATE = """Generate a minimal, verified security patch for the following Python file.

TARGET_FILE: {file_path}
RETRY_ATTEMPT: {attempt}

RED_AGENT_FINDINGS:
{findings_json}

PREVIOUS_VERIFICATION_ERRORS (empty on first attempt):
{verification_errors_json}

ORIGINAL_SOURCE_CODE:
```python
{source_code}
```

Return ONLY the strict JSON patch object."""


# ---------------------------------------------------------------------------
# Metadata Catalogue for Deterministic Mock Enrichment
# ---------------------------------------------------------------------------

VULN_ENRICHMENT_CATALOG: dict[str, dict[str, str]] = {
    VulnerabilityCategory.SQL_INJECTION: {
        "title": "SQL Injection via Unparameterized String Interpolation",
        "cwe": "CWE-89",
        "ai_smell_signature": "LLM defaulted to Python f-string interpolation inside `.execute()` instead of bind parameters.",
        "attack_vector": "Attacker supplies SQL metacharacters (e.g., `' OR '1'='1`) in user-controlled query parameter to bypass WHERE predicates and dump arbitrary records.",
        "poc_payload": "email = \"' OR '1'='1\"",
        "remediation_guidance": "Replace string interpolation with parameterized SQL placeholders (`?`) and pass untrusted values as a bind tuple.",
    },
    VulnerabilityCategory.HARDCODED_SECRET: {
        "title": "Hardcoded Cloud/Application Secret Credential",
        "cwe": "CWE-798",
        "ai_smell_signature": "LLM hallucinated or copied literal API/AWS credentials inline instead of binding environment/secret-manager lookups.",
        "attack_vector": "Any developer, CI log viewer, or attacker with read access to repository history extracts live credentials for unauthorized cloud/API compromise.",
        "poc_payload": "git log -p | grep -E 'AKIA[0-9A-Z]{16}'",
        "remediation_guidance": "Remove hardcoded literal and read credential from `os.environ.get(...)` (fail-closed in production when required).",
    },
    VulnerabilityCategory.BROKEN_ACCESS_CONTROL: {
        "title": "Broken Object Level Authorization (BOLA / IDOR) Business Logic Flaw",
        "cwe": "CWE-639",
        "ai_smell_signature": "LLM generated a clean happy-path lookup function accepting `requester_id`/`requester_role` but omitted the cross-tenant ownership authorization check.",
        "attack_vector": "Authenticated low-privilege user (e.g., `requester_id=1`) requests another tenant's resource (`invoice_id=102`) and receives sensitive billing data.",
        "poc_payload": "get_invoice_details(conn, invoice_id=102, requester_id=1, requester_role='user')",
        "remediation_guidance": "Enforce explicit ownership (`row['owner_id'] == requester_id`) or privileged role (`requester_role == 'admin'`) before returning the resource; raise `PermissionError` otherwise.",
    },
    VulnerabilityCategory.INSECURE_DESERIALIZATION: {
        "title": "Insecure Deserialization Leading to Remote Code Execution",
        "cwe": "CWE-502",
        "ai_smell_signature": "LLM reached for `pickle.loads()` / unsafe `yaml.load()` for quick object serialization on untrusted cache/session payloads.",
        "attack_vector": "Attacker crafts a malicious pickle payload with `__reduce__` invoking `os.system` or arbitrary Python callables during deserialization.",
        "poc_payload": "pickle.dumps(ExploitReduceGadget()) -> load_cached_session(payload)",
        "remediation_guidance": "Replace `pickle.loads` with strict `json.loads` on UTF-8 bytes (or `yaml.safe_load`) and validate expected payload schema.",
    },
    VulnerabilityCategory.WEAK_CRYPTOGRAPHY: {
        "title": "Weak Unsalted Cryptographic Hash for Password Storage",
        "cwe": "CWE-916",
        "ai_smell_signature": "LLM emitted legacy `hashlib.md5()` boilerplate for password hashing without a random salt or key-stretching work factor.",
        "attack_vector": "Offline rainbow-table / GPU cracking recovers plaintext user passwords in seconds after a database read exposure.",
        "poc_payload": "hashcat -m 0 leaked_hashes.txt rockyou.txt",
        "remediation_guidance": "Use `hashlib.pbkdf2_hmac('sha256', password.encode('utf-8'), salt, 260_000)` with per-password `secrets.token_bytes(16)` salt.",
    },
    VulnerabilityCategory.COMMAND_INJECTION: {
        "title": "OS Command Injection via Shell Invocation",
        "cwe": "CWE-78",
        "ai_smell_signature": "LLM enabled `shell=True` or `os.system()` when wiring CLI automation helpers.",
        "attack_vector": "Attacker injects shell separators (`;`, `&&`, `$(...)`) into command arguments to execute arbitrary OS commands.",
        "poc_payload": "arg = 'report.txt; id'",
        "remediation_guidance": "Invoke `subprocess.run` with an explicit argument list and `shell=False`.",
    },
    VulnerabilityCategory.INSECURE_DEPENDENCY: {
        "title": "Deprecated or Insecure Dependency Import",
        "cwe": "CWE-1104",
        "ai_smell_signature": "LLM imported deprecated/unmaintained security packages present in older training corpora.",
        "attack_vector": "Exploiting known unpatched weaknesses or unsafe primitives inside deprecated libraries.",
        "poc_payload": "Inspect dependency import tree for unmaintained primitives.",
        "remediation_guidance": "Replace deprecated module with actively maintained standard library or vetted security libraries.",
    },
}


# ---------------------------------------------------------------------------
# LLM Provider Abstraction & Tiered Router
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class LLMResponse:
    content: str
    provider: str
    model: str
    prompt_tokens_est: int
    completion_tokens_est: int


class LLMProvider(ABC):
    """Pluggable LLM inference interface."""

    provider_name: str = "abstract"

    @abstractmethod
    def complete_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        model: str,
        context: dict[str, Any] | None = None,
    ) -> LLMResponse:
        """Invoke model and return raw JSON response string."""


def _estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


def _strip_json_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


class MockLLMProvider(LLMProvider):
    """Deterministic zero-key local provider for Phase 1 CLI MVP & CI testing.

    Uses real Tier-0 AST signals and surgical AST/code transformations to simulate
    Red Agent auditing and Blue Agent self-healing patch synthesis reliably offline.
    """

    provider_name = "mock"

    def complete_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        model: str,
        context: dict[str, Any] | None = None,
    ) -> LLMResponse:
        ctx = context or {}
        if role == "red":
            payload = self._simulate_red_audit(ctx)
        elif role == "blue":
            payload = self._simulate_blue_patch(ctx)
        else:
            raise ValueError(f"Unsupported agent role: {role}")

        content = json.dumps(payload, indent=2)
        return LLMResponse(
            content=content,
            provider=self.provider_name,
            model=model,
            prompt_tokens_est=_estimate_tokens(system_prompt + user_prompt),
            completion_tokens_est=_estimate_tokens(content),
        )

    def _simulate_red_audit(self, ctx: dict[str, Any]) -> dict[str, Any]:
        file_path: str = ctx["file_path"]
        ast_signals: list[ASTSignal] = ctx["ast_signals"]

        vulnerabilities: list[dict[str, Any]] = []
        for idx, sig in enumerate(ast_signals, start=1):
            meta = VULN_ENRICHMENT_CATALOG.get(
                sig.kind,
                {
                    "title": f"Security Issue: {sig.kind}",
                    "cwe": "CWE-200",
                    "ai_smell_signature": "Suspicious pattern flagged during AI-code audit.",
                    "attack_vector": "Untrusted input reaches sensitive sink without validation.",
                    "poc_payload": "Crafted adversarial input targeting symbol.",
                    "remediation_guidance": "Apply input validation and safe API usage.",
                },
            )
            vulnerabilities.append(
                {
                    "id": f"VULN-{idx:03d}",
                    "title": meta["title"],
                    "category": str(sig.kind),
                    "severity": str(sig.severity),
                    "cwe": meta["cwe"],
                    "file_path": file_path,
                    "line_start": sig.line_start,
                    "line_end": sig.line_end,
                    "symbol": sig.symbol,
                    "ai_smell_signature": meta["ai_smell_signature"],
                    "description": sig.detail,
                    "attack_vector": meta["attack_vector"],
                    "poc_payload": meta["poc_payload"],
                    "remediation_guidance": meta["remediation_guidance"],
                    "confidence": 0.96 if str(sig.severity) == "CRITICAL" else 0.91,
                }
            )

        if not vulnerabilities:
            summary = f"No exploitable vulnerabilities or AI business-logic flaws detected in {file_path}."
        else:
            crit = sum(1 for v in vulnerabilities if v["severity"] == "CRITICAL")
            high = sum(1 for v in vulnerabilities if v["severity"] == "HIGH")
            summary = (
                f"Detected {len(vulnerabilities)} security flaws in {file_path} "
                f"({crit} CRITICAL, {high} HIGH) requiring self-healing remediation."
            )
        return {"summary": summary, "vulnerabilities": vulnerabilities}

    def _simulate_blue_patch(self, ctx: dict[str, Any]) -> dict[str, Any]:
        source_code: str = ctx["source_code"]
        vulnerabilities: list[Vulnerability] = ctx["vulnerabilities"]

        patched = source_code
        addressed: list[str] = []
        rationale_notes: list[str] = []

        categories = {v.category for v in vulnerabilities}

        # 1. Remediate hardcoded secrets -> os.environ.get(...)
        if VulnerabilityCategory.HARDCODED_SECRET in categories:
            secret_vulns = [
                v for v in vulnerabilities if v.category == VulnerabilityCategory.HARDCODED_SECRET
            ]
            patched = self._ensure_import(patched, "os")
            for v in secret_vulns:
                var_name = v.symbol
                pattern = re.compile(
                    rf'^(\s*{re.escape(var_name)}\s*(?::[^=]+)?=\s*)(["\'])(?:\\.|(?!\2).)*\2(.*)$',
                    re.MULTILINE,
                )
                new_patched, count = pattern.subn(
                    rf'\1os.environ.get("{var_name}", "")\3', patched
                )
                if count > 0:
                    patched = new_patched
                    addressed.append(v.id)
            rationale_notes.append(
                "Replaced hardcoded credential literals with `os.environ.get(...)` lookups."
            )

        # 2. Remediate SQL Injection -> parameterized query placeholders
        if VulnerabilityCategory.SQL_INJECTION in categories:
            sqli_vulns = [
                v for v in vulnerabilities if v.category == VulnerabilityCategory.SQL_INJECTION
            ]
            patched, fixed_sqli = self._patch_sql_injections(patched)
            if fixed_sqli:
                addressed.extend(v.id for v in sqli_vulns)
                rationale_notes.append(
                    "Converted interpolated SQL queries to parameterized `?` placeholder bindings."
                )

        # 3. Remediate BOLA / IDOR -> enforce owner_id or admin role check
        if VulnerabilityCategory.BROKEN_ACCESS_CONTROL in categories:
            idor_vulns = [
                v
                for v in vulnerabilities
                if v.category == VulnerabilityCategory.BROKEN_ACCESS_CONTROL
            ]
            for v in idor_vulns:
                patched, ok = self._patch_idor_function(patched, v.symbol)
                if ok:
                    addressed.append(v.id)
            rationale_notes.append(
                "Added strict tenant ownership and admin-role authorization guard raising `PermissionError`."
            )

        # 4. Remediate Insecure Deserialization -> safe JSON / SafeLoader
        if VulnerabilityCategory.INSECURE_DESERIALIZATION in categories:
            deser_vulns = [
                v
                for v in vulnerabilities
                if v.category == VulnerabilityCategory.INSECURE_DESERIALIZATION
            ]
            changed = False
            if "pickle.loads(" in patched:
                patched = self._ensure_import(patched, "json")
                patched = re.sub(
                    r"pickle\.loads\(\s*([^)]+?)\s*\)",
                    r'json.loads(\1.decode("utf-8") if isinstance(\1, (bytes, bytearray)) else \1)',
                    patched,
                )
                # Remove unused `import pickle` line if no AST reference to `pickle` remains
                try:
                    _tree = ast.parse(patched)
                    pickle_used = any(
                        isinstance(n, ast.Name) and n.id == "pickle"
                        for n in ast.walk(_tree)
                    )
                except SyntaxError:
                    pickle_used = True
                if not pickle_used:
                    patched = re.sub(r"^import pickle\r?\n", "", patched, flags=re.MULTILINE)
                changed = True
            if "yaml.load(" in patched:
                patched = re.sub(r"yaml\.load\(([^)]+)\)", r"yaml.safe_load(\1)", patched)
                changed = True
            if changed:
                addressed.extend(v.id for v in deser_vulns)
                rationale_notes.append(
                    "Replaced unsafe deserialization (`pickle.loads`/`yaml.load`) with strict UTF-8 `json.loads`/`yaml.safe_load`."
                )

        # 5. Remediate Weak Cryptography -> salted PBKDF2-HMAC-SHA256
        if VulnerabilityCategory.WEAK_CRYPTOGRAPHY in categories:
            crypto_vulns = [
                v
                for v in vulnerabilities
                if v.category == VulnerabilityCategory.WEAK_CRYPTOGRAPHY
            ]
            patched, fixed_crypto = self._patch_weak_hash(patched)
            if fixed_crypto:
                addressed.extend(v.id for v in crypto_vulns)
                rationale_notes.append(
                    "Upgraded unsalted MD5/SHA1 password hashing to salted `hashlib.pbkdf2_hmac('sha256', ..., 260_000)`."
                )

        # 6. Remediate Command Injection -> shell=False
        if VulnerabilityCategory.COMMAND_INJECTION in categories:
            cmd_vulns = [
                v
                for v in vulnerabilities
                if v.category == VulnerabilityCategory.COMMAND_INJECTION
            ]
            if "shell=True" in patched:
                patched = patched.replace("shell=True", "shell=False")
                addressed.extend(v.id for v in cmd_vulns)
                rationale_notes.append(
                    "Disabled shell interpolation (`shell=False`) in subprocess invocations."
                )

        # Deduplicate preserving order
        seen: set[str] = set()
        dedup_addressed = [x for x in addressed if not (x in seen or seen.add(x))]

        return {
            "addressed_vuln_ids": dedup_addressed,
            "patch_rationale": " ".join(rationale_notes)
            or "Applied minimal security hardening patch.",
            "patched_code": patched,
        }

    @staticmethod
    def _ensure_import(source: str, module_name: str) -> str:
        if re.search(rf"^\s*import\s+{re.escape(module_name)}\b", source, re.MULTILINE):
            return source
        lines = source.splitlines(keepends=True)
        insert_idx = 0
        # Insert after module docstring / __future__ imports / existing imports
        try:
            tree = ast.parse(source)
            for node in tree.body:
                if (
                    isinstance(node, ast.Expr)
                    and isinstance(node.value, ast.Constant)
                    and isinstance(node.value.value, str)
                ):
                    insert_idx = getattr(node, "end_lineno", node.lineno)
                elif isinstance(node, (ast.Import, ast.ImportFrom)):
                    insert_idx = getattr(node, "end_lineno", node.lineno)
                else:
                    break
        except SyntaxError:
            insert_idx = 0
        lines.insert(insert_idx, f"import {module_name}\n")
        return "".join(lines)

    @staticmethod
    def _patch_sql_injections(source: str) -> tuple[str, bool]:
        changed = False
        patched = source

        def _parameterize_sql(sql: str) -> tuple[str, str]:
            exprs = re.findall(r"\{([A-Za-z_]\w*)\}", sql)
            safe_sql = re.sub(r"['\"]?\{[A-Za-z_]\w*\}['\"]?", "?", sql)
            params_tuple = ", ".join(exprs) + ("," if len(exprs) == 1 else "")
            return safe_sql, params_tuple

        # Pattern A: query = f"SELECT ... '{var}'" (or single-quoted) followed by cursor.execute(query)
        for q, not_q in (('"', '[^"\\r\\n]'), ("'", "[^'\\r\\n]")):
            fstring_assign = re.compile(
                rf'^(?P<indent>[ \t]*)(?P<var>\w+)\s*=\s*f{q}(?P<sql>{not_q}*?\{{[A-Za-z_]\w*\}}{not_q}*?){q}[ \t]*\r?\n'
                rf'(?P<indent2>[ \t]*)(?P<cursor>[\w.]+)\.execute\(\s*(?P=var)\s*\)',
                re.MULTILINE,
            )

            def _repl_assign(m: re.Match[str], quote: str = q) -> str:
                nonlocal changed
                changed = True
                safe_sql, params_tuple = _parameterize_sql(m.group("sql"))
                return (
                    f"{m.group('indent')}{m.group('var')} = {quote}{safe_sql}{quote}\n"
                    f"{m.group('indent2')}{m.group('cursor')}.execute({m.group('var')}, ({params_tuple}))"
                )

            patched = fstring_assign.sub(_repl_assign, patched)

            # Pattern B: direct cursor.execute(f"SELECT ... '{var}'")
            inline_fstring = re.compile(
                rf'(?P<cursor>[\w.]+)\.execute\(\s*f{q}(?P<sql>{not_q}*?\{{[A-Za-z_]\w*\}}{not_q}*?){q}\s*\)'
            )

            def _repl_inline(m: re.Match[str], quote: str = q) -> str:
                nonlocal changed
                changed = True
                safe_sql, params_tuple = _parameterize_sql(m.group("sql"))
                return f"{m.group('cursor')}.execute({quote}{safe_sql}{quote}, ({params_tuple}))"

            patched = inline_fstring.sub(_repl_inline, patched)

        return patched, changed

    @staticmethod
    def _patch_idor_function(source: str, func_name: str) -> tuple[str, bool]:
        """Inject explicit ownership / admin role check inside a vulnerable resource-access function."""
        try:
            tree = ast.parse(source)
        except SyntaxError:
            return source, False

        target_fn: ast.FunctionDef | None = None
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name == func_name:
                target_fn = node
                break

        if target_fn is None:
            return source, False

        args = [a.arg for a in target_fn.args.args]
        actor_arg = next(
            (a for a in args if a in {"requester_id", "current_user_id", "actor_id", "caller_id"}),
            None,
        )
        role_arg = next(
            (a for a in args if a in {"requester_role", "current_role", "role"}),
            None,
        )
        if not actor_arg:
            return source, False

        lines = source.splitlines(keepends=True)
        start_idx = target_fn.lineno - 1
        end_idx = getattr(target_fn, "end_lineno", len(lines))
        fn_lines = lines[start_idx:end_idx]

        # Find the final return statement inside the function to guard before returning resource
        insert_rel_idx: int | None = None
        return_indent = "    "
        var_name = "invoice"
        for idx, line in enumerate(fn_lines):
            m_ret = re.match(r"^([ \t]+)return\s+([A-Za-z_]\w*)\b", line)
            if m_ret and m_ret.group(2) != "None":
                insert_rel_idx = idx
                return_indent = m_ret.group(1)
                var_name = m_ret.group(2)

        if insert_rel_idx is None:
            return source, False

        if role_arg:
            cond = (
                f'{return_indent}if {var_name}["owner_id"] != {actor_arg} '
                f'and {role_arg} != "admin":\n'
            )
        else:
            cond = f'{return_indent}if {var_name}["owner_id"] != {actor_arg}:\n'

        guard_lines = [
            cond,
            f'{return_indent}    raise PermissionError("Unauthorized cross-tenant resource access")\n',
        ]
        fn_lines[insert_rel_idx:insert_rel_idx] = guard_lines
        lines[start_idx:end_idx] = fn_lines
        return "".join(lines), True

    @classmethod
    def _patch_weak_hash(cls, source: str) -> tuple[str, bool]:
        pattern = re.compile(
            r'^(?P<indent>[ \t]*)return\s+hashlib\.(?:md5|sha1)\(\s*(?P<arg>[A-Za-z_]\w*)\.encode\([^)]*\)\s*\)\.hexdigest\(\)[ \t]*$',
            re.MULTILINE,
        )
        if not pattern.search(source):
            return source, False

        patched = cls._ensure_import(source, "secrets")

        def _repl(m: re.Match[str]) -> str:
            ind = m.group("indent")
            arg = m.group("arg")
            return (
                f"{ind}salt = secrets.token_bytes(16)\n"
                f'{ind}dk = hashlib.pbkdf2_hmac("sha256", {arg}.encode("utf-8"), salt, 260_000)\n'
                f'{ind}return f"pbkdf2_sha256$260000${{salt.hex()}}${{dk.hex()}}"'
            )

        patched = pattern.sub(_repl, patched)
        return patched, True


class OllamaProvider(LLMProvider):
    """Local Ollama adapter (Tier-1 fast local parsing / offline LLM reasoning)."""

    provider_name = "ollama"

    def __init__(self, base_url: str | None = None, timeout: int = 90) -> None:
        self.base_url = (base_url or os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434")).rstrip("/")
        self.timeout = timeout

    def complete_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        model: str,
        context: dict[str, Any] | None = None,
    ) -> LLMResponse:
        body = json.dumps(
            {
                "model": model,
                "format": "json",
                "stream": False,
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
                "options": {"temperature": 0.1},
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/api/chat",
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.URLError as exc:
            raise RuntimeError(
                f"Ollama request failed at {self.base_url}. Ensure Ollama is running (`ollama serve`): {exc}"
            ) from exc

        content = _strip_json_fences(data["message"]["content"])
        return LLMResponse(
            content=content,
            provider=self.provider_name,
            model=model,
            prompt_tokens_est=data.get("prompt_eval_count", _estimate_tokens(system_prompt + user_prompt)),
            completion_tokens_est=data.get("eval_count", _estimate_tokens(content)),
        )


class OpenAIProvider(LLMProvider):
    """Frontier OpenAI-compatible HTTP adapter (zero third-party SDK needed)."""

    provider_name = "openai"

    def __init__(self, api_key: str | None = None, base_url: str | None = None, timeout: int = 90) -> None:
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1")).rstrip("/")
        self.timeout = timeout

    def complete_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        model: str,
        context: dict[str, Any] | None = None,
    ) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError("OPENAI_API_KEY is not set. Export it or use `--provider mock`.")

        body = json.dumps(
            {
                "model": model,
                "temperature": 0.1,
                "response_format": {"type": "json_object"},
                "messages": [
                    {"role": "system", "content": system_prompt},
                    {"role": "user", "content": user_prompt},
                ],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        content = _strip_json_fences(data["choices"][0]["message"]["content"])
        usage = data.get("usage", {})
        return LLMResponse(
            content=content,
            provider=self.provider_name,
            model=model,
            prompt_tokens_est=usage.get("prompt_tokens", _estimate_tokens(system_prompt + user_prompt)),
            completion_tokens_est=usage.get("completion_tokens", _estimate_tokens(content)),
        )


class AnthropicProvider(LLMProvider):
    """Frontier Anthropic Messages API adapter (zero third-party SDK needed)."""

    provider_name = "anthropic"

    def __init__(self, api_key: str | None = None, timeout: int = 90) -> None:
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.timeout = timeout

    def complete_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        model: str,
        context: dict[str, Any] | None = None,
    ) -> LLMResponse:
        if not self.api_key:
            raise RuntimeError("ANTHROPIC_API_KEY is not set. Export it or use `--provider mock`.")

        body = json.dumps(
            {
                "model": model,
                "max_tokens": 4096,
                "temperature": 0.1,
                "system": system_prompt,
                "messages": [{"role": "user", "content": user_prompt}],
            }
        ).encode("utf-8")
        req = urllib.request.Request(
            "https://api.anthropic.com/v1/messages",
            data=body,
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))

        raw_text = "".join(
            block.get("text", "") for block in data.get("content", []) if block.get("type") == "text"
        )
        content = _strip_json_fences(raw_text)
        usage = data.get("usage", {})
        return LLMResponse(
            content=content,
            provider=self.provider_name,
            model=model,
            prompt_tokens_est=usage.get("input_tokens", _estimate_tokens(system_prompt + user_prompt)),
            completion_tokens_est=usage.get("output_tokens", _estimate_tokens(content)),
        )


class LLMRouter:
    """Routes agent inference calls to the configured local or frontier provider."""

    DEFAULT_MODELS = {
        "mock": "aegis-mock-deterministic-v1",
        "ollama": "qwen2.5-coder:14b",
        "openai": "gpt-4o",
        "anthropic": "claude-sonnet-4-20250514",
    }

    def __init__(self, provider: str = "mock", model: str | None = None) -> None:
        provider_key = provider.lower().strip()
        if provider_key == "mock":
            self.backend: LLMProvider = MockLLMProvider()
        elif provider_key == "ollama":
            self.backend = OllamaProvider()
        elif provider_key == "openai":
            self.backend = OpenAIProvider()
        elif provider_key == "anthropic":
            self.backend = AnthropicProvider()
        else:
            raise ValueError(
                f"Unknown provider '{provider}'. Choose from: mock, ollama, openai, anthropic."
            )
        self.model = model or self.DEFAULT_MODELS[provider_key]

    def call_json(
        self,
        *,
        role: str,
        system_prompt: str,
        user_prompt: str,
        context: dict[str, Any] | None = None,
    ) -> tuple[dict[str, Any], LLMResponse]:
        resp = self.backend.complete_json(
            role=role,
            system_prompt=system_prompt,
            user_prompt=user_prompt,
            model=self.model,
            context=context,
        )
        try:
            parsed = json.loads(resp.content)
        except json.JSONDecodeError as exc:
            raise ValueError(
                f"Agent '{role}' returned malformed JSON from {resp.provider}/{resp.model}: {exc}"
            ) from exc
        return parsed, resp


# ---------------------------------------------------------------------------
# Red Agent (The Auditor) & Blue Agent (The Self-Healing Patcher)
# ---------------------------------------------------------------------------


def _number_lines(source_code: str) -> str:
    return "\n".join(f"{i:4d} | {line}" for i, line in enumerate(source_code.splitlines(), start=1))


class RedAgent:
    """ARTEX-style adversarial auditor combining deterministic AST signals + LLM reasoning."""

    def __init__(self, router: LLMRouter) -> None:
        self.router = router
        self.ast_analyzer = ASTAnalyzer()

    def audit(self, file_path: str, source_code: str) -> RedAuditReport:
        file_hash = hashlib.sha256(source_code.encode("utf-8")).hexdigest()[:16]
        ast_signals, symbols = self.ast_analyzer.analyze(source_code)

        user_prompt = RED_AGENT_USER_TEMPLATE.format(
            file_path=file_path,
            ast_signals_json=json.dumps([s.to_dict() for s in ast_signals], indent=2),
            symbols_json=json.dumps(
                [
                    {
                        "name": s.name,
                        "lines": [s.line_start, s.line_end],
                        "args": s.args,
                        "decorators": s.decorators,
                    }
                    for s in symbols
                ],
                indent=2,
            ),
            numbered_source=_number_lines(source_code),
        )

        parsed, resp = self.router.call_json(
            role="red",
            system_prompt=RED_AGENT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            context={
                "file_path": file_path,
                "source_code": source_code,
                "ast_signals": ast_signals,
                "symbols": symbols,
            },
        )

        vulns = [
            Vulnerability(
                id=str(item.get("id", f"VULN-{idx:03d}")),
                title=str(item["title"]),
                category=str(item["category"]),
                severity=str(item["severity"]).upper(),
                cwe=str(item.get("cwe", "CWE-200")),
                file_path=str(item.get("file_path", file_path)),
                line_start=int(item.get("line_start", 1)),
                line_end=int(item.get("line_end", item.get("line_start", 1))),
                symbol=str(item.get("symbol", "<unknown>")),
                ai_smell_signature=str(item.get("ai_smell_signature", "")),
                description=str(item.get("description", "")),
                attack_vector=str(item.get("attack_vector", "")),
                poc_payload=str(item.get("poc_payload", "")),
                remediation_guidance=str(item.get("remediation_guidance", "")),
                confidence=float(item.get("confidence", 0.9)),
            )
            for idx, item in enumerate(parsed.get("vulnerabilities", []), start=1)
        ]

        return RedAuditReport(
            target_file=file_path,
            file_hash=file_hash,
            provider=resp.provider,
            model_used=resp.model,
            ast_signals_count=len(ast_signals),
            vulnerabilities=vulns,
            summary=str(parsed.get("summary", "")),
            prompt_tokens_est=resp.prompt_tokens_est,
            completion_tokens_est=resp.completion_tokens_est,
            raw_prompt=f"[SYSTEM]\n{RED_AGENT_SYSTEM_PROMPT}\n\n[USER]\n{user_prompt}",
        )


class BlueAgent:
    """Self-healing defender generating minimal secure patches and git unified diffs."""

    def __init__(self, router: LLMRouter) -> None:
        self.router = router

    def generate_patch(
        self,
        *,
        file_path: str,
        source_code: str,
        red_report: RedAuditReport,
        attempt: int = 1,
        previous_verification_errors: list[str] | None = None,
    ) -> BluePatchResult:
        errors = previous_verification_errors or []
        user_prompt = BLUE_AGENT_USER_TEMPLATE.format(
            file_path=file_path,
            attempt=attempt,
            findings_json=json.dumps([v.to_dict() for v in red_report.vulnerabilities], indent=2),
            verification_errors_json=json.dumps(errors, indent=2),
            source_code=source_code,
        )

        parsed, resp = self.router.call_json(
            role="blue",
            system_prompt=BLUE_AGENT_SYSTEM_PROMPT,
            user_prompt=user_prompt,
            context={
                "file_path": file_path,
                "source_code": source_code,
                "vulnerabilities": red_report.vulnerabilities,
                "previous_verification_errors": errors,
            },
        )

        patched_code = str(parsed.get("patched_code", source_code))
        if patched_code and not patched_code.endswith("\n"):
            patched_code += "\n"

        unified_diff, added, removed, blast_pct = DiffEngine.generate_git_diff(
            original_code=source_code,
            patched_code=patched_code,
            file_path=file_path,
        )

        return BluePatchResult(
            target_file=file_path,
            provider=resp.provider,
            model_used=resp.model,
            attempt=attempt,
            original_code=source_code,
            patched_code=patched_code,
            unified_diff=unified_diff,
            addressed_vuln_ids=[str(i) for i in parsed.get("addressed_vuln_ids", [])],
            patch_rationale=str(parsed.get("patch_rationale", "")),
            lines_added=added,
            lines_removed=removed,
            blast_radius_pct=blast_pct,
            raw_prompt=f"[SYSTEM]\n{BLUE_AGENT_SYSTEM_PROMPT}\n\n[USER]\n{user_prompt}",
        )
