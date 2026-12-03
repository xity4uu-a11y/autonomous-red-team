"""OASIS SARIF 2.1.0 exporter for GitHub Code Scanning / Security tab integration."""

from __future__ import annotations

import json
from typing import Any

from core.schemas import PipelineRunSummary

SARIF_LEVEL_MAP = {
    "CRITICAL": "error",
    "HIGH": "error",
    "MEDIUM": "warning",
    "LOW": "note",
}


def build_sarif_report(summary: PipelineRunSummary) -> dict[str, Any]:
    """Convert an Aegis PipelineRunSummary into valid SARIF 2.1.0 JSON."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    for file_res in summary.results:
        for vuln in file_res.red_report.vulnerabilities:
            rule_id = f"AEGIS-{vuln.category}"
            if rule_id not in rules_by_id:
                rules_by_id[rule_id] = {
                    "id": rule_id,
                    "name": vuln.category,
                    "shortDescription": {"text": vuln.title},
                    "fullDescription": {"text": vuln.description or vuln.title},
                    "help": {
                        "text": (
                            f"{vuln.remediation_guidance}\n"
                            f"AI Smell Signature: {vuln.ai_smell_signature}\n"
                            f"PoC: {vuln.poc_payload}"
                        )
                    },
                    "properties": {
                        "tags": ["security", "ai-generated-code", vuln.cwe.lower()],
                        "security-severity": "9.5" if vuln.severity == "CRITICAL" else "7.8",
                    },
                }

            results.append(
                {
                    "ruleId": rule_id,
                    "level": SARIF_LEVEL_MAP.get(vuln.severity.upper(), "warning"),
                    "message": {
                        "text": (
                            f"[{vuln.id}] {vuln.title} ({vuln.cwe}) in `{vuln.symbol}`: "
                            f"{vuln.description} | Attack: {vuln.attack_vector}"
                        )
                    },
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": file_res.target_file},
                                "region": {
                                    "startLine": max(1, vuln.line_start),
                                    "endLine": max(vuln.line_start, vuln.line_end),
                                },
                            }
                        }
                    ],
                    "properties": {
                        "cwe": vuln.cwe,
                        "severity": vuln.severity,
                        "ai_smell_signature": vuln.ai_smell_signature,
                        "poc_payload": vuln.poc_payload,
                        "self_heal_status": str(file_res.status),
                    },
                }
            )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Aegis Red-Blue AI-Code Auditor",
                        "version": "0.2.0",
                        "informationUri": "https://github.com/xity4uu-a11y/autonomous-red-team",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def export_sarif_json(summary: PipelineRunSummary, indent: int = 2) -> str:
    return json.dumps(build_sarif_report(summary), indent=indent)
