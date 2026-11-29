"""Unified async httpx OpenAI-compatible Chat Completions client (R-05).

Covers Gemini, Groq, and local Ollama via ONE OpenAI-compatible interface:
- Separate trusted httpx.AsyncClient (NEVER routed through SSRFGuardedBackend so localhost Ollama works!).
- Automatic failover chain (Gemini -> Groq -> Ollama) with bounded exponential backoff on 429/5xx.
- 1-shot JSON schema repair for malformed tool calls.
- Exact HTTP call count & token/cost accounting across retries, repairs, and failed attempts.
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
    """Raised when all configured LLM providers fail or return unrepairable JSON.

    Carries exact spent HTTP call count, tokens, and USD cost so budget accounting stays exact.
    """

    def __init__(
        self,
        message: str,
        *,
        http_calls: int = 0,
        prompt_tokens: int = 0,
        completion_tokens: int = 0,
        cost_usd: float = 0.0,
    ) -> None:
        super().__init__(message)
        self.http_calls = http_calls
        self.prompt_tokens = prompt_tokens
        self.completion_tokens = completion_tokens
        self.cost_usd = cost_usd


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
    http_calls: int = 1


def _extract_json_object(raw: str) -> dict[str, Any] | None:
    """Parse raw JSON object FIRST so quoted ```json ...``` fences inside 'thought' never hijack parsing (Audit #1)."""
    text = (raw or "").strip()
    if not text:
        return None
    # 1. Try direct json.loads on the full stripped payload first!
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj
    except json.JSONDecodeError:
        pass
    # 2. Fallback to fenced markdown JSON block only when direct json.loads fails
    fenced = _JSON_FENCE_RE.search(text)
    if fenced:
        try:
            obj = json.loads(fenced.group(1))
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
    # 3. Last-resort outermost brace slice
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
    ) -> tuple[str, int, int, int, int]:
        headers = {"Content-Type": "application/json", "Authorization": f"Bearer {api_key}"}
        payload = {
            "model": model,
            "messages": messages,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
        }
        t0 = time.perf_counter()
        last_err: Exception | None = None
        calls_made = 0
        for attempt in range(max_retries + 1):
            calls_made += 1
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
                if not isinstance(data, dict):
                    raise ValueError("LLM JSON payload must be an object")
                choices = data.get("choices")
                if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
                    raise ValueError("LLM response missing valid choices[0] object")
                msg_obj = choices[0].get("message")
                if not isinstance(msg_obj, dict):
                    raise ValueError("LLM response missing valid message object")
                content = str(msg_obj.get("content") or "")
                usage = data.get("usage") if isinstance(data.get("usage"), dict) else {}
                pt = int(usage.get("prompt_tokens") or 0)
                ct = int(usage.get("completion_tokens") or 0)
                return content, pt, ct, max(1, int((time.perf_counter() - t0) * 1000)), calls_made
            except (httpx.TimeoutException, httpx.TransportError, httpx.HTTPStatusError) as exc:
                last_err = exc
                if attempt < max_retries and not isinstance(exc, httpx.HTTPStatusError):
                    await asyncio.sleep((0.25 * (2**attempt)) + random.uniform(0.0, 0.1))
                    continue
                break
            except (ValueError, TypeError, AttributeError, KeyError) as exc:
                # Preserve exact http_calls count on malformed/non-JSON provider payloads! (Audit #13)
                raise LLMUnavailableError(f"Malformed LLM response: {exc}", http_calls=calls_made) from exc
        raise LLMUnavailableError(
            f"LLM request failed: {type(last_err).__name__ if last_err else 'UnknownError'}: {last_err}",
            http_calls=calls_made,
        )

    async def complete_json(
        self,
        *,
        messages: list[dict[str, str]],
        providers: list[str],
        required_keys: tuple[str, ...] = ("action",),
    ) -> LLMResponse:
        """Execute JSON completion across ordered failover providers with 1-shot schema repair."""
        errors: list[str] = []
        total_http_calls = 0
        total_pt = 0
        total_ct = 0
        total_cost = 0.0

        for provider in providers:
            if provider == "deterministic-offline":
                continue
            ep = self._provider_endpoint(provider)
            if ep is None:
                continue
            url, model, api_key = ep
            try:
                content, pt, ct, lat_ms, calls = await self._post_once(
                    url=url, model=model, api_key=api_key, messages=messages
                )
                total_http_calls += calls
                total_pt += pt
                total_ct += ct
                total_cost = round(total_cost + estimate_cost_usd(model, pt, ct, provider=provider), 6)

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
                    r_content, r_pt, r_ct, r_lat, r_calls = await self._post_once(
                        url=url, model=model, api_key=api_key, messages=repair_msgs, max_retries=0
                    )
                    total_http_calls += r_calls
                    total_pt += r_pt
                    total_ct += r_ct
                    total_cost = round(total_cost + estimate_cost_usd(model, r_pt, r_ct, provider=provider), 6)
                    lat_ms += r_lat
                    parsed = _extract_json_object(r_content)
                    content = r_content
                    if parsed is None or not all(k in parsed for k in required_keys):
                        raise LLMUnavailableError(f"{provider} failed 1-shot JSON schema repair")

                return LLMResponse(
                    provider=provider,
                    model=model,
                    content=content,
                    parsed=parsed,
                    prompt_tokens=total_pt,
                    completion_tokens=total_ct,
                    cost_usd=total_cost,
                    latency_ms=lat_ms,
                    repair_used=repair_used,
                    http_calls=total_http_calls,
                )
            except asyncio.CancelledError:
                raise
            except LLMUnavailableError as exc:
                total_http_calls += exc.http_calls
                errors.append(f"{provider}: {exc}")
                continue
            except Exception as exc:
                errors.append(f"{provider}: {exc}")
                continue

        raise LLMUnavailableError(
            f"All LLM providers failed ({'; '.join(errors) or 'none configured'})",
            http_calls=total_http_calls,
            prompt_tokens=total_pt,
            completion_tokens=total_ct,
            cost_usd=total_cost,
        )
