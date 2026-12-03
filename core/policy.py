"""Enterprise security policy engine and token cost estimator."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

# Approximate USD per 1M tokens (input, output) for CISO cost telemetry
MODEL_PRICING_PER_1M: dict[str, tuple[float, float]] = {
    "aegis-mock-deterministic-v1": (0.0, 0.0),
    "qwen2.5-coder:14b": (0.0, 0.0),
    "llama3.1:8b": (0.0, 0.0),
    "gpt-4o": (2.50, 10.00),
    "claude-sonnet-4-20250514": (3.00, 15.00),
}


@dataclass(slots=True)
class AegisPolicy:
    """Repository merge-gate and LLM routing policy."""

    policy_version: str = "1.0"
    enforcement_mode: str = "block_unverified"  # block_unverified | advisory
    block_on_severities: list[str] = field(default_factory=lambda: ["CRITICAL", "HIGH"])
    max_retries: int = 3
    max_blast_radius_pct: float = 60.0
    context_slice_max_chars: int = 12000
    tier1_triage_provider: str = "mock"
    tier1_triage_model: str = "qwen2.5-coder:14b"
    tier2_reasoning_provider: str = "mock"
    tier2_reasoning_model: str = "claude-sonnet-4-20250514"
    sandbox_backend: str = "local"
    enable_semgrep_bridge: bool = True
    auto_generate_sarif: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AegisPolicy:
        valid_fields = {f for f in cls.__dataclass_fields__}
        filtered = {k: v for k, v in data.items() if k in valid_fields}
        return cls(**filtered)


def load_policy(path: str | Path = "aegis.policy.json") -> AegisPolicy:
    p = Path(path)
    if not p.is_file():
        return AegisPolicy()
    data = json.loads(p.read_text(encoding="utf-8"))
    return AegisPolicy.from_dict(data)


def save_policy(policy: AegisPolicy, path: str | Path = "aegis.policy.json") -> None:
    p = Path(path)
    p.write_text(json.dumps(policy.to_dict(), indent=2) + "\n", encoding="utf-8")


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
) -> float:
    in_rate, out_rate = MODEL_PRICING_PER_1M.get(model, (3.0, 15.0))
    return round(
        (prompt_tokens / 1_000_000.0) * in_rate
        + (completion_tokens / 1_000_000.0) * out_rate,
        6,
    )
