"""Pinned per-1M-token pricing constants for deterministic cost tracking."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class ModelRate:
    input_per_1m_usd: float
    output_per_1m_usd: float


MODEL_RATES_USD: dict[str, ModelRate] = {
    "gemini-2.5-flash": ModelRate(input_per_1m_usd=0.15, output_per_1m_usd=0.60),
    "llama-3.3-70b-versatile": ModelRate(input_per_1m_usd=0.59, output_per_1m_usd=0.79),
    "llama3.2": ModelRate(input_per_1m_usd=0.0, output_per_1m_usd=0.0),
    "qwen2.5:7b": ModelRate(input_per_1m_usd=0.0, output_per_1m_usd=0.0),
    "deterministic-offline": ModelRate(input_per_1m_usd=0.0, output_per_1m_usd=0.0),
}


def estimate_cost_usd(model: str, prompt_tokens: int, completion_tokens: int) -> float:
    """Return rounded USD estimate for a single LLM call using pinned rates."""
    rate = MODEL_RATES_USD.get(model, ModelRate(0.0, 0.0))
    cost = (
        (max(0, prompt_tokens) / 1_000_000.0) * rate.input_per_1m_usd
        + (max(0, completion_tokens) / 1_000_000.0) * rate.output_per_1m_usd
    )
    return round(cost, 6)
