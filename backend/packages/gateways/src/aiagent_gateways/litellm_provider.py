"""Lazy-loaded LiteLLM SDK provider adapter (Spec Section 6.3).

CRITICAL INVARIANT: `litellm` MUST NEVER be imported at module top-level. It is imported
strictly inside `_import_litellm()` when a `litellm` route is actually invoked.
"""

from __future__ import annotations

import asyncio
import importlib
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable
from typing import Any

from aiagent_core.config import Secret

from .providers import Capability, ProviderError, ProviderEvent


class LiteLLMProviderError(ProviderError):
    """ProviderError subclass that preserves optional Retry-After without leaking secrets or raw bodies."""

    def __init__(self, code: str, retryable: bool, *, retry_after_s: float | None = None) -> None:
        super().__init__(code, retryable)
        self.retry_after_s = retry_after_s


def _import_litellm() -> Any:
    """Strictly lazy-load the optional `litellm` SDK only when a litellm route executes."""
    try:
        return importlib.import_module("litellm")
    except Exception as exc:
        raise LiteLLMProviderError("SDK_UNAVAILABLE", retryable=False) from exc


def _extract_status_code(exc: BaseException) -> int | None:
    for attr in ("status_code", "http_status"):
        val = getattr(exc, attr, None)
        if isinstance(val, int):
            return val
    resp = getattr(exc, "response", None)
    if resp is not None:
        sc = getattr(resp, "status_code", None)
        if isinstance(sc, int):
            return sc
    return None


def _extract_retry_after(exc: BaseException) -> float | None:
    direct = getattr(exc, "retry_after", None)
    if isinstance(direct, (int, float)) and not isinstance(direct, bool) and direct >= 0:
        return float(direct)
    resp = getattr(exc, "response", None)
    headers = getattr(resp, "headers", None) if resp is not None else None
    if headers is not None:
        raw = headers.get("retry-after") or headers.get("Retry-After")
        if raw is not None:
            try:
                val = float(str(raw).strip())
                if val >= 0:
                    return val
            except ValueError:
                return None
    return None


def classify_litellm_error(exc: BaseException, *, secrets: Iterable[str] = ()) -> LiteLLMProviderError:
    """Classify an upstream LiteLLM exception into a safe, redacted ProviderError."""
    del secrets  # Raw exception text and secrets are never included in returned error messages.
    if isinstance(exc, LiteLLMProviderError):
        return exc
    if isinstance(exc, ProviderError):
        return LiteLLMProviderError(exc.code, exc.retryable)

    name = type(exc).__name__.lower()
    status = _extract_status_code(exc)
    msg_lower = str(exc).lower()

    if isinstance(exc, (TimeoutError, asyncio.TimeoutError)) or "timeout" in name or status in (408, 504):
        return LiteLLMProviderError("TIMEOUT", retryable=True)

    if status in (401, 403) or "authentication" in name or "permissiondenied" in name:
        return LiteLLMProviderError("AUTH_INVALID", retryable=False)

    if status == 402 or "budgetexceeded" in name or "insufficient_quota" in msg_lower or "quota" in msg_lower:
        return LiteLLMProviderError("QUOTA_EXCEEDED", retryable=False)

    if status == 429 or "ratelimit" in name:
        return LiteLLMProviderError("RATE_LIMITED", retryable=True, retry_after_s=_extract_retry_after(exc))

    if (
        "unsupportedparams" in name
        or "unsupported" in msg_lower
        or (status == 400 and ("not support" in msg_lower or "capability" in msg_lower or "tool" in msg_lower))
    ):
        return LiteLLMProviderError("CAPABILITY_UNSUPPORTED", retryable=False)

    if (status is not None and 500 <= status <= 599) or any(
        k in name for k in ("serviceunavailable", "internalserver", "apiconnection", "badgateway")
    ):
        return LiteLLMProviderError("UPSTREAM_UNAVAILABLE", retryable=True)

    return LiteLLMProviderError("UPSTREAM_UNAVAILABLE", retryable=False)


def _get_attr_or_key(obj: Any, key: str, default: Any = None) -> Any:
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


def _extract_usage_dict(usage_obj: Any) -> dict[str, int]:
    if usage_obj is None:
        return {}
    out: dict[str, int] = {}
    prompt_tokens = _get_attr_or_key(usage_obj, "prompt_tokens")
    completion_tokens = _get_attr_or_key(usage_obj, "completion_tokens")
    if isinstance(prompt_tokens, int) and not isinstance(prompt_tokens, bool):
        out["input_tokens"] = prompt_tokens
    if isinstance(completion_tokens, int) and not isinstance(completion_tokens, bool):
        out["output_tokens"] = completion_tokens
    prompt_details = _get_attr_or_key(usage_obj, "prompt_tokens_details")
    if prompt_details is not None:
        cached = _get_attr_or_key(prompt_details, "cached_tokens")
        if isinstance(cached, int) and not isinstance(cached, bool):
            out["cached_input_tokens"] = cached
    completion_details = _get_attr_or_key(usage_obj, "completion_tokens_details")
    if completion_details is not None:
        reasoning = _get_attr_or_key(completion_details, "reasoning_tokens")
        if isinstance(reasoning, int) and not isinstance(reasoning, bool):
            out["reasoning_tokens"] = reasoning
    return out


class LiteLLMProvider:
    """Per-connection LiteLLM SDK streaming adapter with strict lazy import and isolated credentials."""

    def __init__(
        self,
        *,
        provider_id: str,
        api_key: Secret,
        model_prefix: str = "",
        timeout_s: float = 120.0,
        acompletion_fn: Callable[..., Awaitable[Any]] | None = None,
        verified: bool = True,
        max_context_chars: int = 400_000,
        max_output_tokens: int = 4096,
    ) -> None:
        self.provider_id = provider_id
        self._api_key = api_key
        self._model_prefix = model_prefix
        self._timeout_s = timeout_s
        self._acompletion_fn = acompletion_fn
        self._verified = verified
        self._max_context_chars = max_context_chars
        self._max_output_tokens = max_output_tokens
        self.last_usage_known: bool = False

    def _format_model(self, model: str) -> str:
        if self._model_prefix and not model.startswith(self._model_prefix):
            return f"{self._model_prefix}{model}"
        return model

    def _resolve_acompletion(self) -> Callable[..., Awaitable[Any]]:
        if self._acompletion_fn is not None:
            return self._acompletion_fn
        sdk = _import_litellm()
        fn = getattr(sdk, "acompletion", None)
        if not callable(fn):
            raise LiteLLMProviderError("SDK_UNAVAILABLE", retryable=False)
        return fn  # type: ignore[no-any-return]

    def capability(self, model: str) -> Capability:
        del model
        return Capability(
            tools=True,
            streaming=True,
            max_context_chars=self._max_context_chars,
            provider=self.provider_id,
            external_recipient=True,
            max_output_tokens=self._max_output_tokens,
            verified=self._verified,
            verification_status="VERIFIED" if self._verified else "UNVERIFIED",
            source="litellm_sdk",
        )

    async def verify_auth(self, *, model: str, timeout_s: float | None = None) -> dict[str, Any]:
        """Verify credentials via a minimal non-streaming call without touching global env/SDK state."""
        acompletion = self._resolve_acompletion()
        eff_timeout = self._timeout_s if timeout_s is None else timeout_s
        full_model = self._format_model(model)
        try:
            await acompletion(
                model=full_model,
                messages=[{"role": "user", "content": "ping"}],
                api_key=self._api_key.reveal(),
                num_retries=0,
                max_retries=0,
                timeout=eff_timeout,
                stream=False,
                max_tokens=1,
                drop_params=False,
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise classify_litellm_error(exc, secrets=(self._api_key.reveal(),)) from None
        return {"ok": True, "provider": self.provider_id, "model": full_model}

    async def stream(
        self,
        model: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]] | None = None,
        *,
        max_output_tokens: int | None = None,
        timeout_s: float | None = None,
        **extra: Any,
    ) -> AsyncIterator[ProviderEvent]:
        """Stream normalized ProviderEvent items from LiteLLM without mutating global SDK state."""
        acompletion = self._resolve_acompletion()
        eff_timeout = self._timeout_s if timeout_s is None else timeout_s
        full_model = self._format_model(model)

        kwargs: dict[str, Any] = {
            "model": full_model,
            "messages": messages,
            "api_key": self._api_key.reveal(),
            "num_retries": 0,
            "max_retries": 0,
            "timeout": eff_timeout,
            "stream": True,
            "stream_options": {"include_usage": True},
            "drop_params": False,
        }
        if tools:
            kwargs["tools"] = tools
        if max_output_tokens is not None:
            kwargs["max_tokens"] = max_output_tokens
        for k, v in extra.items():
            if k not in ("api_key", "num_retries", "max_retries", "stream", "drop_params"):
                kwargs[k] = v

        self.last_usage_known = False
        try:
            raw_stream = await acompletion(**kwargs)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise classify_litellm_error(exc, secrets=(self._api_key.reveal(),)) from None

        active_tools: dict[int, str] = {}
        emitted_usage = False
        cancelled = False

        try:
            async for chunk in raw_stream:
                usage_obj = _get_attr_or_key(chunk, "usage")
                u_dict = _extract_usage_dict(usage_obj)
                if u_dict:
                    emitted_usage = True
                    self.last_usage_known = True
                    yield ProviderEvent("usage", usage=u_dict)

                choices = _get_attr_or_key(chunk, "choices") or []
                if not choices:
                    continue
                choice = choices[0]
                delta = _get_attr_or_key(choice, "delta")
                if delta is not None:
                    reasoning = _get_attr_or_key(delta, "reasoning_content") or _get_attr_or_key(delta, "reasoning")
                    if isinstance(reasoning, str) and reasoning:
                        yield ProviderEvent("reasoning", text=reasoning)

                    content = _get_attr_or_key(delta, "content")
                    if isinstance(content, str) and content:
                        yield ProviderEvent("text", text=content)

                    tool_calls = _get_attr_or_key(delta, "tool_calls") or []
                    for tc in tool_calls:
                        idx_raw = _get_attr_or_key(tc, "index", 0)
                        idx = idx_raw if isinstance(idx_raw, int) else 0
                        tc_id = _get_attr_or_key(tc, "id")
                        fn = _get_attr_or_key(tc, "function")
                        fn_name = _get_attr_or_key(fn, "name") if fn is not None else None
                        fn_args = _get_attr_or_key(fn, "arguments") if fn is not None else None

                        if idx not in active_tools:
                            resolved_id = str(tc_id) if tc_id else f"tool_{idx}"
                            active_tools[idx] = resolved_id
                            yield ProviderEvent(
                                "tool_start",
                                tool_id=resolved_id,
                                tool_name=str(fn_name or ""),
                            )
                        if isinstance(fn_args, str) and fn_args:
                            yield ProviderEvent(
                                "tool_args",
                                tool_id=active_tools[idx],
                                text=fn_args,
                            )

                finish_reason = _get_attr_or_key(choice, "finish_reason")
                if finish_reason is not None:
                    for idx in sorted(list(active_tools.keys())):
                        yield ProviderEvent("tool_end", tool_id=active_tools.pop(idx))

            # Close any dangling tool calls cleanly on normal stream completion.
            for idx in sorted(list(active_tools.keys())):
                yield ProviderEvent("tool_end", tool_id=active_tools.pop(idx))
            if not emitted_usage:
                self.last_usage_known = False
            yield ProviderEvent("stop")
        except asyncio.CancelledError:
            cancelled = True
            raise
        except Exception as exc:
            raise classify_litellm_error(exc, secrets=(self._api_key.reveal(),)) from None
        finally:
            aclose = getattr(raw_stream, "aclose", None)
            if callable(aclose):
                try:
                    await aclose()
                except Exception:
                    pass
            del cancelled
