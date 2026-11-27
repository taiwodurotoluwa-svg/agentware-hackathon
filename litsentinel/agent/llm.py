"""Unified ~80-line async httpx OpenAI-compatible Chat Completions client (R-05).

Covers Gemini, Groq, and local Ollama via ONE OpenAI-compatible interface:
- Separate trusted httpx.AsyncClient (NEVER routed through SSRFGuardedBackend so localhost Ollama works!).
- Automatic failover chain (Gemini -> Groq -> Ollama) with bounded exponential backoff on 429/5xx.
- 1-shot JSON schema repair for malformed tool calls.
- Sub-50ms cancellation on asyncio.Task.cancel() for Kill Switch responsiveness.
"""

from __future__ import annotations

import asyncio
import json
import os
import random
import re
import time
from dataclasses import dataclass
from typing import Any

import httpx

from litsentinel.pricing import estimate_cost_usd

PROVIDER_DEFAULTS: dict[str, tuple[str, str]] = {
    "gemini": ("https://generativelanguage.googleapis.com/v1beta/openai", "gemini-3.5-flash-lite"),
    "groq": ("https://api.groq.com/openai/v1", "llama-3.3-70b-versatile"),
    "ollama": ("http://localhost:11434/v1", "llama3.2"),
}
_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL)


class LLMUnavailableError(RuntimeError):
    """Raised when all configured LLM providers fail or return unrepairable JSON."""


@dataclass(frozen=True)
class LLMResponse:
    provider: str
    model: str
    content: str
    parsed: dict[str, Any]
    prompt_tokens: int
    completion_tokens: int
    cost_usd: float
    latency_ms: int
    repair_used: bool = False


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    text = (raw or "").strip()
    if not text:
        return None
    fenced = _JSON_FENCE_RE.search(text)
    if fenced:
        text = fenced.group(1)
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start >= 0 and end > start:
            try:
                obj = json.loads(text[start : end + 1])
                return obj if isinstance(obj, dict) else None
            except json.JSONDecodeError:
                return None
    return None


class UnifiedLLMClient:
    """Single async OpenAI-compatible client with Gemini -> Groq -> Ollama failover & 1-shot repair."""

    def __init__(
        self,
        *,
        timeout_sec: float = 20.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client = httpx.AsyncClient(
            timeout=httpx.Timeout(timeout_sec),
            trust_env=False,
            transport=transport,
        )

    async def __aenter__(self) -> "UnifiedLLMClient":
        return self

    async def __aexit__(self, *_exc: Any) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    def _provider_endpoint(self, provider: str) -> tuple[str, str, str] | None:
        if provider == "gemini":
            key = os.getenv("GEMINI_API_KEY", "").strip()
            if not key:
                return None
            base, default_model = PROVIDER_DEFAULTS["gemini"]
            return f"{base}/chat/completions", os.getenv("GEMINI_MODEL", default_model).strip(), key
        if provider == "groq":
            key = os.getenv("GROQ_API_KEY", "").strip()
            if not key:
                return None
            base, default_model = PROVIDER_DEFAULTS["groq"]
            return f"{base}/chat/completions", os.getenv("GROQ_MODEL", default_model).strip(), key
        if provider == "ollama":
            raw_base = os.getenv("OLLAMA_BASE_URL", "").strip()
            if not raw_base:
                return None
            base = raw_base.rstrip("/")
            if not base.endswith("/v1"):
                base = f"{base}/v1"
            return f"{base}/chat/completions", os.getenv("OLLAMA_MODEL", "llama3.2").strip(), "ollama"
        return None

    async def _post_once(
        self,
        *,
        url: str,
        model: str,
        api_key: str,
        messages: list[dict[str, str]],
        max_retries: int = 2,
    ) -> tuple[str, int, int, int]:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }
        t0 = time.perf_counter()
        last_err: Exception | None = None
        for attempt in range(max_retries + 1):
            try:
                resp = await self._client.post(url, headers=headers, json=payload)
                if resp.status_code in {429, 500, 502, 503, 504} and attempt < max_retries:
                    await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                    continue
                if resp.status_code != 200:
                    raise httpx.HTTPStatusError(
                        f"HTTP {resp.status_code}", request=resp.request, response=resp
                    )
                data = resp.json()
                choice = (data.get("choices") or [{}])[0]
                content = str((choice.get("message") or {}).get("content") or "")
                usage = data.get("usage") or {}
                pt = int(usage.get("prompt_tokens") or 0)
                ct = int(usage.get("completion_tokens") or 0)
                return content, pt, ct, max(1, int((time.perf_counter() - t0) * 1000))
            except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                last_err = exc
                if attempt < max_retries and not isinstance(exc, httpx.HTTPStatusError):
                    await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                    continue
                break
        raise LLMUnavailableError(f"LLM request failed: {last_err}")

    async def complete_json(
        self,
        *,
        messages: list[dict[str, str]],
        providers: list[str],
        required_keys: tuple[str, ...] = ("action",),
    ) -> LLMResponse:
        """Execute JSON completion across ordered failover providers with 1-shot schema repair."""
        errors: list[str] = []
        for provider in providers:
            if provider == "deterministic-offline":
                continue
            ep = self._provider_endpoint(provider)
            if ep is None:
                continue
            url, model, api_key = ep
            try:
                content, pt, ct, lat_ms = await self._post_once(
                    url=url, model=model, api_key=api_key, messages=messages
                )
                parsed = _extract_json_object(content)
                repair_used = False
                if parsed is None or not all(k in parsed for k in required_keys):
                    repair_used = True
                    repair_msgs = [
                        *messages,
                        {"role": "assistant", "content": content[:600]},
                        {
                            "role": "user",
                            "content": (
                                f"Your previous output was not valid JSON with required keys {list(required_keys)}. "
                                "Respond ONLY with a single valid JSON object matching the schema."
                            ),
                        },
                    ]
                    r_content, r_pt, r_ct, r_lat = await self._post_once(
                        url=url, model=model, api_key=api_key, messages=repair_msgs, max_retries=0
                    )
                    pt += r_pt
                    ct += r_ct
                    lat_ms += r_lat
                    parsed = _extract_json_object(r_content)
                    content = r_content
                    if parsed is None or not all(k in parsed for k in required_keys):
                        raise LLMUnavailableError(f"{provider} failed 1-shot JSON schema repair")

                cost = estimate_cost_usd(model, pt, ct)
                return LLMResponse(
                    provider=provider,
                    model=model,
                    content=content,
                    parsed=parsed,
                    prompt_tokens=pt,
                    completion_tokens=ct,
                    cost_usd=cost,
                    latency_ms=lat_ms,
                    repair_used=repair_used,
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                errors.append(f"{provider}: {exc}")
                continue

        raise LLMUnavailableError(f"All LLM providers failed ({'; '.join(errors) or 'none configured'})")
