"""Pinned per-1M-token pricing constants for deterministic cost tracking."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelRate:
    input_per_1m_usd: float
    output_per_1m_usd: float


MODEL_RATES_USD: dict[str, ModelRate] = {
    "gemini-3.5-flash-lite": ModelRate(input_per_1m_usd=0.30, output_per_1m_usd=2.50),
    "gemini-3.8-flash": ModelRate(input_per_1m_usd=0.75, output_per_1m_usd=3.75),
    "gemini-3.6-flash": ModelRate(input_per_1m_usd=0.50, output_per_1m_usd=3.00),
    "gemini-2.5-flash": ModelRate(input_per_1m_usd=0.30, output_per_1m_usd=2.50),
    "gemini-2.5-flash-lite": ModelRate(input_per_1m_usd=0.10, output_per_1m_usd=0.40),
    "llama-3.3-70b-versatile": ModelRate(input_per_1m_usd=0.59, output_per_1m_usd=0.79),
    "llama3.2": ModelRate(input_per_1m_usd=0.0, output_per_1m_usd=0.0),
    "qwen2.5:7b": ModelRate(input_per_1m_usd=0.0, output_per_1m_usd=0.0),
    "deterministic-offline": ModelRate(input_per_1m_usd=0.0, output_per_1m_usd=0.0),
}

# Conservative non-zero fallback rate so unpinned cloud models never silently bypass max_estimated_cost_usd
UNKNOWN_CLOUD_FALLBACK_RATE = ModelRate(input_per_1m_usd=0.50, output_per_1m_usd=2.50)
_LOCAL_ZERO_COST_PROVIDERS = frozenset({"ollama", "deterministic-offline"})


def estimate_cost_usd(
    model: str,
    prompt_tokens: int,
    completion_tokens: int,
    *,
    provider: str | None = None,
) -> float:
    """Return rounded USD estimate for a single LLM call using pinned rates (with conservative cloud fallback)."""
    if provider in _LOCAL_ZERO_COST_PROVIDERS:
        return 0.0
    rate = MODEL_RATES_USD.get(model)
    if rate is None:
        # Local Ollama tags (e.g. "llama3.2:latest", "qwen2.5:14b") have ':' or known local prefixes; cloud gets fallback
        low = (model or "").lower()
        if ":" in low or low.startswith(("llama3", "qwen", "mistral", "phi", "gemma")):
            rate = ModelRate(0.0, 0.0)
        else:
            rate = UNKNOWN_CLOUD_FALLBACK_RATE
    cost = (
        (max(0, prompt_tokens) / 1_000_000.0) * rate.input_per_1m_usd
        + (max(0, completion_tokens) / 1_000_000.0) * rate.output_per_1m_usd
    )
    return round(cost, 6)
