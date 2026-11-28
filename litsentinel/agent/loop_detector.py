"""6-Step Sliding-Window Loop Detector & Hard Circuit Breakers (SPEC.md §5.2)."""

from __future__ import annotations

import hashlib
import json
from collections import deque
from typing import Any

from litsentinel.models import BudgetSnapshot


class BudgetExceededError(RuntimeError):
    """Raised when any hard patrol budget ceiling is hit (triggers HALTED_BUDGET cleanly)."""

    def __init__(self, reason: str, metric: str) -> None:
        super().__init__(reason)
        self.reason = reason
        self.metric = metric


class SlidingWindowLoopDetector:
    """Detects repeated calls (trips on occurrence > max_repeats) AND 2-step oscillations (A -> B -> A -> B)."""

    def __init__(self, *, window_size: int = 6, max_repeats: int = 2) -> None:
        self.window_size = window_size
        self.max_repeats = max(1, max_repeats)
        self._window: deque[tuple[str, str]] = deque(maxlen=window_size)

    def reset(self) -> None:
        self._window.clear()

    @staticmethod
    def _args_hash(args: dict[str, Any]) -> str:
        canon = json.dumps(
            args or {},
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=True,
            default=str,
        )
        return hashlib.sha256(canon.encode("utf-8")).hexdigest()[:16]

    def record_and_check(self, tool_name: str, args: dict[str, Any]) -> bool:
        """Record `(tool_name, args_hash)` FIRST so eviction reflects true `window_size`;
        return True when count > max_repeats OR A->B->A->B oscillation occurs (Audit #6)."""
        sig = (tool_name, self._args_hash(args))
        self._window.append(sig)
        # 1. Exact repeat ceiling over the true sliding window: max_repeats=2 allows 2 occurrences, trips on 3rd
        if sum(1 for item in self._window if item == sig) > self.max_repeats:
            return True
        # 2. 2-step oscillation check: A -> B -> A -> B triggers immediately on the 4th step
        if (
            len(self._window) >= 4
            and self._window[-4] == self._window[-2]
            and self._window[-3] == self._window[-1]
            and self._window[-4] != self._window[-3]
        ):
            return True
        return False


class BudgetGuard:
    """Enforces hard patrol budget ceilings before every item, LLM call, and tool execution."""

    def __init__(
        self,
        *,
        max_total_llm_calls: int = 60,
        max_consecutive_tool_errors: int = 3,
    ) -> None:
        self.max_total_llm_calls = max_total_llm_calls
        self.max_consecutive_tool_errors = max_consecutive_tool_errors
        self.llm_calls_used: int = 0
        self.consecutive_tool_errors: int = 0

    def record_tool_success(self) -> None:
        self.consecutive_tool_errors = 0

    def record_tool_error(self) -> None:
        self.consecutive_tool_errors += 1

    def assert_within_budget(self, budget: BudgetSnapshot) -> None:
        if budget.steps_used >= budget.steps_max:
            raise BudgetExceededError(
                f"Step ceiling reached ({budget.steps_used}/{budget.steps_max})", "steps"
            )
        if self.llm_calls_used >= self.max_total_llm_calls:
            raise BudgetExceededError(
                f"LLM call ceiling reached ({self.llm_calls_used}/{self.max_total_llm_calls})",
                "llm_calls",
            )
        if budget.tokens_used >= budget.tokens_max:
            raise BudgetExceededError(
                f"Token ceiling reached ({budget.tokens_used}/{budget.tokens_max})", "tokens"
            )
        if budget.cost_usd >= budget.cost_max:
            raise BudgetExceededError(
                f"Cost ceiling reached (${budget.cost_usd:.4f}/${budget.cost_max:.4f})", "cost"
            )
        if budget.elapsed_sec >= budget.elapsed_max:
            raise BudgetExceededError(
                f"Duration ceiling reached ({budget.elapsed_sec:.1f}s/{budget.elapsed_max}s)",
                "elapsed",
            )
        if self.consecutive_tool_errors >= self.max_consecutive_tool_errors:
            raise BudgetExceededError(
                f"Consecutive tool error breaker tripped ({self.consecutive_tool_errors})",
                "consecutive_errors",
            )

    def assert_post_llm_within_budget(self, budget: BudgetSnapshot) -> None:
        """Immediate post-LLM ceiling check BEFORE executing the proposed tool (Major #3).

        Uses strict `>` for `llm_calls_used` so the N-th allowed LLM call can execute its tool,
        while any repair/failover overshoot (> max_total_llm_calls) OR token/cost/duration breach
        trips HALTED_BUDGET immediately before launching side-effecting or network-heavy tools.
        """
        if budget.steps_used >= budget.steps_max:
            raise BudgetExceededError(
                f"Step ceiling reached ({budget.steps_used}/{budget.steps_max})", "steps"
            )
        if self.llm_calls_used > self.max_total_llm_calls:
            raise BudgetExceededError(
                f"LLM call ceiling exceeded ({self.llm_calls_used}/{self.max_total_llm_calls})",
                "llm_calls",
            )
        if budget.tokens_used >= budget.tokens_max:
            raise BudgetExceededError(
                f"Token ceiling reached ({budget.tokens_used}/{budget.tokens_max})", "tokens"
            )
        if budget.cost_usd >= budget.cost_max:
            raise BudgetExceededError(
                f"Cost ceiling reached (${budget.cost_usd:.4f}/${budget.cost_max:.4f})", "cost"
            )
        if budget.elapsed_sec >= budget.elapsed_max:
            raise BudgetExceededError(
                f"Duration ceiling reached ({budget.elapsed_sec:.1f}s/{budget.elapsed_max}s)",
                "elapsed",
            )
        if self.consecutive_tool_errors >= self.max_consecutive_tool_errors:
            raise BudgetExceededError(
                f"Consecutive tool error breaker tripped ({self.consecutive_tool_errors})",
                "consecutive_errors",
            )
