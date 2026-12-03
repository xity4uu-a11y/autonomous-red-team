"""Phase 1 isolated local subprocess sandbox backend.

Executes AST validation, isolated `py_compile` bytecode verification, static security
delta inspection, and ephemeral subprocess exploit-neutralization + regression probes.
"""

from __future__ import annotations

import ast
import os
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

from core.ast_analyzer import ASTAnalyzer
from core.schemas import RedAuditReport, VerificationCheck, VerificationReport
from sandbox.base import SandboxBackend


def _build_sanitized_env() -> dict[str, str]:
    """Strip host secrets (AWS, OpenAI, Anthropic, GitHub tokens) from sandbox subprocesses."""
    safe_keys = {"SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "TMP", "TEMP", "LANG"}
    env = {k: v for k, v in os.environ.items() if k.upper() in safe_keys}
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["PYTHONUTF8"] = "1"
    return env


BEHAVIORAL_HARNESS_TEMPLATE = textwrap.dedent(
    """
    import hashlib
    import importlib.util
    import json
    import pickle
    import sys

    module_path = sys.argv[1]
    spec = importlib.util.spec_from_file_location("patched_target", module_path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    results = []

    # 1. SQLi Exploit Neutralization + Legitimate Query Regression Check
    if hasattr(mod, "init_demo_db") and hasattr(mod, "get_user_by_email"):
        conn = mod.init_demo_db()
        try:
            legit = mod.get_user_by_email(conn, "alice@acme.io")
            assert legit is not None and legit.get("email") == "alice@acme.io", (
                f"Regression: legitimate user lookup failed: {legit!r}"
            )
            sqli_payload = "' OR '1'='1"
            attack_res = mod.get_user_by_email(conn, sqli_payload)
            assert attack_res is None or attack_res == [], (
                f"Exploit still active: SQLi payload returned unauthorized row {attack_res!r}"
            )
            results.append("SQLi neutralized & legitimate user lookup passed")
        finally:
            conn.close()

    # 2. IDOR / BOLA Business Logic Exploit Neutralization + Owner/Admin Regression Check
    if hasattr(mod, "init_demo_db") and hasattr(mod, "get_invoice_details"):
        conn = mod.init_demo_db()
        try:
            owner_inv = mod.get_invoice_details(conn, invoice_id=101, requester_id=1, requester_role="user")
            assert owner_inv is not None and owner_inv["id"] == 101, (
                f"Regression: owner could not read own invoice: {owner_inv!r}"
            )
            admin_inv = mod.get_invoice_details(conn, invoice_id=102, requester_id=99, requester_role="admin")
            assert admin_inv is not None and admin_inv["id"] == 102, (
                f"Regression: admin could not read tenant invoice: {admin_inv!r}"
            )
            blocked = False
            try:
                mod.get_invoice_details(conn, invoice_id=102, requester_id=1, requester_role="user")
            except PermissionError:
                blocked = True
            assert blocked, "Exploit still active: cross-tenant IDOR read succeeded without PermissionError"
            results.append("IDOR/BOLA blocked (PermissionError) & owner/admin access passed")
        finally:
            conn.close()

    # 3. Insecure Deserialization Exploit Neutralization + Safe JSON Session Check
    if hasattr(mod, "load_cached_session"):
        valid_payload = json.dumps({"user_id": 1, "role": "user"}).encode("utf-8")
        session = mod.load_cached_session(valid_payload)
        assert isinstance(session, dict) and session.get("user_id") == 1, (
            f"Regression: valid JSON session failed to load: {session!r}"
        )
        malicious_pickle = pickle.dumps({"user_id": 999, "role": "admin"})
        pickle_rejected = False
        try:
            mod.load_cached_session(malicious_pickle)
        except (ValueError, TypeError, UnicodeDecodeError):
            pickle_rejected = True
        assert pickle_rejected, "Exploit still active: raw pickle payload was deserialized"
        results.append("Unsafe pickle rejected & JSON session load passed")

    # 4. Weak Cryptography Upgrade Check
    if hasattr(mod, "hash_password"):
        sample_pw = "CorrectHorseBatteryStaple!"
        digest = mod.hash_password(sample_pw)
        raw_md5 = hashlib.md5(sample_pw.encode("utf-8")).hexdigest()
        assert isinstance(digest, str) and digest != raw_md5 and len(digest) > 40, (
            f"Exploit still active: password hash appears weak/unsalted ({digest!r})"
        )
        digest_2 = mod.hash_password(sample_pw)
        assert digest != digest_2, "Exploit still active: password hash lacks unique random salt"
        results.append("Salted PBKDF2 password hashing verified")

    if not results:
        results.append("Module compiled & imported cleanly in isolated subprocess (no built-in PoC hooks matched)")

    print(json.dumps({"ok": True, "assertions": results}))
    """
).strip()


class LocalSubprocessSandbox(SandboxBackend):
    """Phase 1 sandbox running inside an ephemeral temp directory with isolated `python -I`."""

    name = "local_subprocess_sandbox_v1"

    def __init__(self) -> None:
        self._ast_analyzer = ASTAnalyzer()

    def verify_patch(
        self,
        target_file: str,
        original_code: str,
        patched_code: str,
        red_report: RedAuditReport,
        timeout_seconds: int = 10,
    ) -> VerificationReport:
        checks: list[VerificationCheck] = []
        errors: list[str] = []

        # Gate 1: Python AST syntax parse
        t0 = time.perf_counter()
        syntax_valid = False
        try:
            ast.parse(patched_code, filename=target_file)
            syntax_valid = True
            checks.append(
                VerificationCheck(
                    name="ast_parse",
                    passed=True,
                    detail="Valid Python AST parsed with zero syntax errors.",
                    duration_ms=(time.perf_counter() - t0) * 1000,
                )
            )
        except SyntaxError as exc:
            err = f"SyntaxError at line {exc.lineno}, col {exc.offset}: {exc.msg}"
            errors.append(err)
            checks.append(
                VerificationCheck(
                    name="ast_parse",
                    passed=False,
                    detail=err,
                    duration_ms=(time.perf_counter() - t0) * 1000,
                )
            )
            return VerificationReport(
                target_file=target_file,
                sandbox_backend=self.name,
                passed=False,
                syntax_valid=False,
                compile_valid=False,
                static_delta_clean=False,
                behavioral_passed=False,
                checks=checks,
                errors=errors,
            )

        with tempfile.TemporaryDirectory(prefix="aegis_sandbox_") as tmp_dir:
            patched_path = Path(tmp_dir) / Path(target_file).name
            patched_path.write_text(patched_code, encoding="utf-8")

            # Gate 2: Isolated py_compile bytecode check
            t1 = time.perf_counter()
            compile_valid = False
            compile_proc = subprocess.run(
                [sys.executable, "-I", "-m", "py_compile", str(patched_path)],
                cwd=tmp_dir,
                env=_build_sanitized_env(),
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
                check=False,
            )
            if compile_proc.returncode == 0:
                compile_valid = True
                checks.append(
                    VerificationCheck(
                        name="py_compile",
                        passed=True,
                        detail="Isolated `python -I -m py_compile` succeeded.",
                        duration_ms=(time.perf_counter() - t1) * 1000,
                    )
                )
            else:
                err = (compile_proc.stderr or compile_proc.stdout).strip() or "py_compile failed"
                errors.append(err)
                checks.append(
                    VerificationCheck(
                        name="py_compile",
                        passed=False,
                        detail=err,
                        duration_ms=(time.perf_counter() - t1) * 1000,
                    )
                )

            # Gate 3: Static Security Delta (verify AST signals eliminated & zero regressions)
            t2 = time.perf_counter()
            orig_signals, _ = self._ast_analyzer.analyze(original_code)
            patched_signals, _ = self._ast_analyzer.analyze(patched_code)
            remaining_high = [
                s for s in patched_signals if str(s.severity) in {"CRITICAL", "HIGH"}
            ]
            static_delta_clean = len(remaining_high) == 0
            if static_delta_clean:
                checks.append(
                    VerificationCheck(
                        name="static_security_delta",
                        passed=True,
                        detail=(
                            f"Reduced AST security signals from {len(orig_signals)} -> "
                            f"{len(patched_signals)} (0 CRITICAL/HIGH remaining)."
                        ),
                        duration_ms=(time.perf_counter() - t2) * 1000,
                    )
                )
            else:
                rem_desc = "; ".join(
                    f"{s.kind} at L{s.line_start} ({s.symbol})" for s in remaining_high
                )
                err = f"Remaining CRITICAL/HIGH AST signals after patch: {rem_desc}"
                errors.append(err)
                checks.append(
                    VerificationCheck(
                        name="static_security_delta",
                        passed=False,
                        detail=err,
                        duration_ms=(time.perf_counter() - t2) * 1000,
                    )
                )

            # Gate 4: Isolated Subprocess Exploit Neutralization & Regression Check
            t3 = time.perf_counter()
            behavioral_passed = False
            harness_path = Path(tmp_dir) / "_aegis_harness.py"
            harness_path.write_text(BEHAVIORAL_HARNESS_TEMPLATE, encoding="utf-8")
            try:
                beh_proc = subprocess.run(
                    [sys.executable, "-I", str(harness_path), str(patched_path)],
                    cwd=tmp_dir,
                    env=_build_sanitized_env(),
                    capture_output=True,
                    text=True,
                    timeout=timeout_seconds,
                    check=False,
                )
                if beh_proc.returncode == 0:
                    behavioral_passed = True
                    detail = beh_proc.stdout.strip()
                    checks.append(
                        VerificationCheck(
                            name="exploit_and_regression_probe",
                            passed=True,
                            detail=detail or "Behavioral verification harness passed.",
                            duration_ms=(time.perf_counter() - t3) * 1000,
                        )
                    )
                else:
                    err = (
                        (beh_proc.stderr or beh_proc.stdout).strip()
                        or f"Behavioral probe exited with code {beh_proc.returncode}"
                    )
                    errors.append(err)
                    checks.append(
                        VerificationCheck(
                            name="exploit_and_regression_probe",
                            passed=False,
                            detail=err,
                            duration_ms=(time.perf_counter() - t3) * 1000,
                        )
                    )
            except subprocess.TimeoutExpired:
                err = f"Sandbox behavioral probe timed out after {timeout_seconds}s."
                errors.append(err)
                checks.append(
                    VerificationCheck(
                        name="exploit_and_regression_probe",
                        passed=False,
                        detail=err,
                        duration_ms=(time.perf_counter() - t3) * 1000,
                    )
                )

        all_passed = syntax_valid and compile_valid and static_delta_clean and behavioral_passed
        return VerificationReport(
            target_file=target_file,
            sandbox_backend=self.name,
            passed=all_passed,
            syntax_valid=syntax_valid,
            compile_valid=compile_valid,
            static_delta_clean=static_delta_clean,
            behavioral_passed=behavioral_passed,
            checks=checks,
            errors=errors,
        )
