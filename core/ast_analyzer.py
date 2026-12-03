"""Deterministic Python AST pre-analyzer (Tier 0 engine).

Extracts high-signal security candidates and symbol context before invoking LLMs.
Phase 2 extends this layer with Tree-sitter multi-language call graphs + Semgrep.
"""

from __future__ import annotations

import ast
import re
from dataclasses import dataclass

from core.schemas import ASTSignal, Severity, VulnerabilityCategory

SECRET_VAR_KEYWORDS = (
    "AWS_ACCESS_KEY",
    "AWS_SECRET",
    "API_KEY",
    "SECRET_KEY",
    "JWT_SECRET",
    "PRIVATE_KEY",
    "DB_PASSWORD",
    "PASSWORD",
    "AUTH_TOKEN",
    "CLIENT_SECRET",
    "ACCESS_TOKEN",
)

SECRET_VALUE_PATTERNS = (
    re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    re.compile(r"\bsk-[A-Za-z0-9]{16,}\b"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
)

SENSITIVE_ACTION_KEYWORDS = (
    "invoice",
    "order",
    "account",
    "payment",
    "billing",
    "record",
    "document",
    "delete_",
    "update_",
    "transfer_",
    "withdraw_",
    "approve_",
    "refund_",
)

RESOURCE_PARAM_KEYWORDS = (
    "invoice_id",
    "order_id",
    "account_id",
    "record_id",
    "doc_id",
    "document_id",
    "target_user_id",
    "payment_id",
)

ACTOR_PARAM_KEYWORDS = (
    "requester_id",
    "current_user",
    "current_user_id",
    "actor_id",
    "caller_id",
    "requester_role",
    "current_role",
)

DEPRECATED_OR_RISKY_MODULES = {
    "Crypto": "PyCrypto is unmaintained with known cryptographic vulnerabilities; migrate to `cryptography`.",
    "telnetlib": "Cleartext protocol module `telnetlib` is deprecated and insecure.",
    "marshal": "`marshal` is not secure against maliciously constructed data.",
}


@dataclass(slots=True)
class SymbolSummary:
    name: str
    line_start: int
    line_end: int
    args: list[str]
    decorators: list[str]


class ASTAnalyzer:
    """Zero-dependency deterministic Python AST security analyzer."""

    def analyze(self, source_code: str) -> tuple[list[ASTSignal], list[SymbolSummary]]:
        """Parse source code and return deterministic security signals + symbol map."""
        tree = ast.parse(source_code)
        lines = source_code.splitlines()
        signals: list[ASTSignal] = []
        symbols: list[SymbolSummary] = []

        self._check_imports(tree, lines, signals)
        self._check_hardcoded_secrets(tree, lines, signals)
        self._check_functions(tree, lines, signals, symbols)
        self._check_module_level_calls(tree, lines, signals)

        # Sort deterministically by line number then kind
        signals.sort(key=lambda s: (s.line_start, s.kind))
        return signals, symbols

    def _snippet(self, lines: list[str], start: int, end: int) -> str:
        s_idx = max(0, start - 1)
        e_idx = min(len(lines), end)
        return "\n".join(lines[s_idx:e_idx]).strip()

    def _check_imports(
        self, tree: ast.AST, lines: list[str], signals: list[ASTSignal]
    ) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root_mod = alias.name.split(".")[0]
                    if root_mod in DEPRECATED_OR_RISKY_MODULES:
                        signals.append(
                            ASTSignal(
                                kind=VulnerabilityCategory.INSECURE_DEPENDENCY,
                                severity=Severity.HIGH,
                                line_start=node.lineno,
                                line_end=getattr(node, "end_lineno", node.lineno),
                                symbol=alias.name,
                                snippet=self._snippet(lines, node.lineno, node.lineno),
                                detail=DEPRECATED_OR_RISKY_MODULES[root_mod],
                            )
                        )
            elif isinstance(node, ast.ImportFrom) and node.module:
                root_mod = node.module.split(".")[0]
                if root_mod in DEPRECATED_OR_RISKY_MODULES:
                    signals.append(
                        ASTSignal(
                            kind=VulnerabilityCategory.INSECURE_DEPENDENCY,
                            severity=Severity.HIGH,
                            line_start=node.lineno,
                            line_end=getattr(node, "end_lineno", node.lineno),
                            symbol=node.module,
                            snippet=self._snippet(lines, node.lineno, node.lineno),
                            detail=DEPRECATED_OR_RISKY_MODULES[root_mod],
                        )
                    )

    def _check_hardcoded_secrets(
        self, tree: ast.AST, lines: list[str], signals: list[ASTSignal]
    ) -> None:
        for node in ast.walk(tree):
            target_names: list[str] = []
            value_node: ast.AST | None = None

            if isinstance(node, ast.Assign):
                value_node = node.value
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        target_names.append(target.id)
                    elif isinstance(target, ast.Attribute):
                        target_names.append(target.attr)
            elif isinstance(node, ast.AnnAssign) and node.value is not None:
                value_node = node.value
                if isinstance(node.target, ast.Name):
                    target_names.append(node.target.id)

            if not isinstance(value_node, ast.Constant) or not isinstance(
                value_node.value, str
            ):
                continue

            raw_val = value_node.value.strip()
            if len(raw_val) < 8:
                continue

            matched_pattern = any(pat.search(raw_val) for pat in SECRET_VALUE_PATTERNS)
            matched_var = any(
                any(kw in name.upper() for kw in SECRET_VAR_KEYWORDS)
                for name in target_names
            )

            if matched_pattern or matched_var:
                symbol = target_names[0] if target_names else "<literal>"
                severity = Severity.CRITICAL if matched_pattern else Severity.HIGH
                signals.append(
                    ASTSignal(
                        kind=VulnerabilityCategory.HARDCODED_SECRET,
                        severity=severity,
                        line_start=node.lineno,
                        line_end=getattr(node, "end_lineno", node.lineno),
                        symbol=symbol,
                        snippet=self._snippet(
                            lines,
                            node.lineno,
                            getattr(node, "end_lineno", node.lineno),
                        ),
                        detail=(
                            f"Hardcoded secret literal assigned to `{symbol}`. "
                            "Credentials must be injected via environment variables or a secret manager."
                        ),
                    )
                )

    def _is_interpolated_string_expr(self, expr: ast.AST) -> bool:
        if isinstance(expr, ast.JoinedStr):
            return True
        if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
            return True
        if (
            isinstance(expr, ast.Call)
            and isinstance(expr.func, ast.Attribute)
            and expr.func.attr == "format"
        ):
            return True
        return False

    def _collect_tainted_query_vars(self, func_node: ast.AST) -> set[str]:
        tainted: set[str] = set()
        for node in ast.walk(func_node):
            if isinstance(node, ast.Assign) and self._is_interpolated_string_expr(
                node.value
            ):
                for target in node.targets:
                    if isinstance(target, ast.Name):
                        tainted.add(target.id)
            elif (
                isinstance(node, ast.AnnAssign)
                and node.value is not None
                and isinstance(node.target, ast.Name)
                and self._is_interpolated_string_expr(node.value)
            ):
                tainted.add(node.target.id)
        return tainted

    def _inspect_calls_in_scope(
        self,
        scope_node: ast.AST,
        scope_name: str,
        lines: list[str],
        signals: list[ASTSignal],
        tainted_vars: set[str],
    ) -> None:
        for node in ast.walk(scope_node):
            if not isinstance(node, ast.Call):
                continue

            lineno = node.lineno
            end_lineno = getattr(node, "end_lineno", lineno)
            snippet = self._snippet(lines, lineno, end_lineno)

            # 1. SQL Injection: cursor.execute(f"...") or tainted variable
            if isinstance(node.func, ast.Attribute) and node.func.attr in {
                "execute",
                "executemany",
            }:
                if node.args:
                    first_arg = node.args[0]
                    is_direct_interp = self._is_interpolated_string_expr(first_arg)
                    is_tainted_var = (
                        isinstance(first_arg, ast.Name)
                        and first_arg.id in tainted_vars
                    )
                    if is_direct_interp or is_tainted_var:
                        signals.append(
                            ASTSignal(
                                kind=VulnerabilityCategory.SQL_INJECTION,
                                severity=Severity.CRITICAL,
                                line_start=lineno,
                                line_end=end_lineno,
                                symbol=scope_name,
                                snippet=snippet,
                                detail=(
                                    "Dynamic SQL query constructed via string interpolation/concatenation "
                                    "passed into `.execute()`. Use parameterized queries (`?` or `%s` bindings)."
                                ),
                            )
                        )

            # 2. Insecure Deserialization / Arbitrary Code Execution
            full_call = self._resolve_call_name(node.func)
            if full_call in {
                "pickle.loads",
                "pickle.load",
                "_pickle.loads",
                "marshal.loads",
                "eval",
                "exec",
            }:
                signals.append(
                    ASTSignal(
                        kind=VulnerabilityCategory.INSECURE_DESERIALIZATION,
                        severity=Severity.CRITICAL,
                        line_start=lineno,
                        line_end=end_lineno,
                        symbol=scope_name,
                        snippet=snippet,
                        detail=(
                            f"Dangerous deserialization/execution call `{full_call}()` allows "
                            "arbitrary code execution on untrusted input."
                        ),
                    )
                )
            elif full_call == "yaml.load":
                loader_kw = next(
                    (kw for kw in node.keywords if kw.arg == "Loader"), None
                )
                safe_loader = loader_kw is not None and (
                    "SafeLoader" in ast.unparse(loader_kw.value)
                )
                if not safe_loader:
                    signals.append(
                        ASTSignal(
                            kind=VulnerabilityCategory.INSECURE_DESERIALIZATION,
                            severity=Severity.CRITICAL,
                            line_start=lineno,
                            line_end=end_lineno,
                            symbol=scope_name,
                            snippet=snippet,
                            detail="`yaml.load()` called without `SafeLoader`; use `yaml.safe_load()`.",
                        )
                    )

            # 3. Command Injection
            if full_call in {
                "subprocess.run",
                "subprocess.Popen",
                "subprocess.call",
                "subprocess.check_output",
                "subprocess.check_call",
            }:
                shell_kw = next(
                    (kw for kw in node.keywords if kw.arg == "shell"), None
                )
                if (
                    shell_kw is not None
                    and isinstance(shell_kw.value, ast.Constant)
                    and shell_kw.value.value is True
                ):
                    signals.append(
                        ASTSignal(
                            kind=VulnerabilityCategory.COMMAND_INJECTION,
                            severity=Severity.HIGH,
                            line_start=lineno,
                            line_end=end_lineno,
                            symbol=scope_name,
                            snippet=snippet,
                            detail=f"`{full_call}(..., shell=True)` exposes shell metacharacter injection.",
                        )
                    )
            elif full_call in {"os.system", "os.popen"}:
                signals.append(
                    ASTSignal(
                        kind=VulnerabilityCategory.COMMAND_INJECTION,
                        severity=Severity.HIGH,
                        line_start=lineno,
                        line_end=end_lineno,
                        symbol=scope_name,
                        snippet=snippet,
                        detail=f"`{full_call}()` invokes a system shell; prefer `subprocess.run([...], shell=False)`.",
                    )
                )

            # 4. Weak Cryptography (MD5/SHA1 for security/passwords)
            if full_call in {"hashlib.md5", "hashlib.sha1"}:
                used_for_sec_false = any(
                    kw.arg == "usedforsecurity"
                    and isinstance(kw.value, ast.Constant)
                    and kw.value.value is False
                    for kw in node.keywords
                )
                if not used_for_sec_false:
                    signals.append(
                        ASTSignal(
                            kind=VulnerabilityCategory.WEAK_CRYPTOGRAPHY,
                            severity=Severity.HIGH,
                            line_start=lineno,
                            line_end=end_lineno,
                            symbol=scope_name,
                            snippet=snippet,
                            detail=(
                                f"`{full_call}()` is cryptographically broken and unsalted; "
                                "use `hashlib.pbkdf2_hmac('sha256', ...)` or `scrypt`/Argon2 with random salt."
                            ),
                        )
                    )

    def _check_idor_logic_flaw(
        self,
        func: ast.FunctionDef | ast.AsyncFunctionDef,
        lines: list[str],
        signals: list[ASTSignal],
    ) -> None:
        """Detect AI-style BOLA/IDOR where requester context is accepted but never enforced."""
        fn_lower = func.name.lower()
        if not any(kw in fn_lower for kw in SENSITIVE_ACTION_KEYWORDS):
            return

        arg_names = [a.arg for a in func.args.args]
        resource_args = [
            a for a in arg_names if any(k in a.lower() for k in RESOURCE_PARAM_KEYWORDS)
        ]
        actor_args = [
            a for a in arg_names if any(k in a.lower() for k in ACTOR_PARAM_KEYWORDS)
        ]

        if not resource_args or not actor_args:
            return

        # Check whether any actor parameter is referenced inside an If/Assert condition
        # OR passed as a parameter into a SQL query filtering by owner/user.
        actor_guarded = False
        for node in ast.walk(func):
            if isinstance(node, (ast.If, ast.Assert)):
                test_names = {
                    n.id for n in ast.walk(node.test) if isinstance(n, ast.Name)
                }
                if test_names.intersection(actor_args):
                    actor_guarded = True
                    break
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "execute"
                and len(node.args) >= 2
            ):
                param_names = {
                    n.id for n in ast.walk(node.args[1]) if isinstance(n, ast.Name)
                }
                if param_names.intersection(actor_args):
                    actor_guarded = True
                    break

        if not actor_guarded:
            end_line = getattr(func, "end_lineno", func.lineno)
            signals.append(
                ASTSignal(
                    kind=VulnerabilityCategory.BROKEN_ACCESS_CONTROL,
                    severity=Severity.CRITICAL,
                    line_start=func.lineno,
                    line_end=end_line,
                    symbol=func.name,
                    snippet=self._snippet(lines, func.lineno, min(end_line, func.lineno + 10)),
                    detail=(
                        f"Function `{func.name}` accesses sensitive resource `{resource_args[0]}` "
                        f"and accepts actor context `{', '.join(actor_args)}`, but never enforces "
                        "ownership or role authorization (BOLA / IDOR business logic flaw)."
                    ),
                )
            )

    def _check_functions(
        self,
        tree: ast.Module,
        lines: list[str],
        signals: list[ASTSignal],
        symbols: list[SymbolSummary],
    ) -> None:
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                symbols.append(
                    SymbolSummary(
                        name=node.name,
                        line_start=node.lineno,
                        line_end=getattr(node, "end_lineno", node.lineno),
                        args=[a.arg for a in node.args.args],
                        decorators=[ast.unparse(d) for d in node.decorator_list],
                    )
                )
                tainted_vars = self._collect_tainted_query_vars(node)
                self._inspect_calls_in_scope(
                    node, node.name, lines, signals, tainted_vars
                )
                self._check_idor_logic_flaw(node, lines, signals)

    def _check_module_level_calls(
        self, tree: ast.Module, lines: list[str], signals: list[ASTSignal]
    ) -> None:
        # Inspect statements directly at module scope (not inside function defs)
        module_stmts = [
            stmt
            for stmt in tree.body
            if not isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        ]
        if not module_stmts:
            return
        wrapper = ast.Module(body=module_stmts, type_ignores=[])
        tainted_vars = self._collect_tainted_query_vars(wrapper)
        self._inspect_calls_in_scope(
            wrapper, "<module>", lines, signals, tainted_vars
        )

    @staticmethod
    def _resolve_call_name(func_node: ast.AST) -> str:
        if isinstance(func_node, ast.Name):
            return func_node.id
        if isinstance(func_node, ast.Attribute):
            parent = ASTAnalyzer._resolve_call_name(func_node.value)
            return f"{parent}.{func_node.attr}" if parent else func_node.attr
        return ""
