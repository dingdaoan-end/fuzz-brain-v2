"""LLM access: provider adapters, tier routing, fallback chains (§4).

The paper uses three tiers with fallback chains and temperature 0.1. This module
exposes one interface — ``chat(messages, tools, tier) -> LLMResponse`` — and hides
which provider answers.

Providers
    ``anthropic``  Claude models, tool-use blocks
    ``openai``     any OpenAI-compatible endpoint (OpenAI, DeepSeek, vLLM, Ollama)
    ``mock``       a deterministic, offline analyst (see ``fb2.mock_brain``)

The mock provider exists because this reproduction was built and validated with no
model credentials available. It speaks the same tool-calling protocol as the real
providers, so the agent loop, the tools and the pipeline are exercised end to end;
swapping ``--llm anthropic`` changes nothing above this layer.
"""
from __future__ import annotations

import json
import os
import random
import re
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence

from .config import Settings, TierConfig


# --------------------------------------------------------------------------
# Message / response types
# --------------------------------------------------------------------------


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: Dict[str, Any] = field(default_factory=dict)


@dataclass
class Message:
    role: str  # system | user | assistant | tool
    content: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    tool_call_id: str = ""
    name: str = ""

    def to_dict(self) -> Dict[str, Any]:
        d: Dict[str, Any] = {"role": self.role}
        if self.content:
            d["content"] = self.content
        if self.tool_calls:
            d["tool_calls"] = [
                {"id": c.id, "name": c.name, "arguments": c.arguments}
                for c in self.tool_calls
            ]
        if self.tool_call_id:
            d["tool_call_id"] = self.tool_call_id
        if self.name:
            d["name"] = self.name
        return d


@dataclass
class LLMResponse:
    text: str = ""
    tool_calls: List[ToolCall] = field(default_factory=list)
    model: str = ""
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    latency: float = 0.0
    error: str = ""

    @property
    def wants_tools(self) -> bool:
        return bool(self.tool_calls)


class LLMClient(Protocol):
    name: str

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[Dict[str, Any]],
        model: str,
        temperature: float,
        max_tokens: int,
        role: str = "",
    ) -> LLMResponse: ...


# --------------------------------------------------------------------------
# Provider: OpenAI-compatible
# --------------------------------------------------------------------------

#: Rough list prices, USD per 1M tokens (input, output). Used only for the cost
#: accounting the paper reports; they are not billing-accurate.
_PRICES = {
    "claude-opus-4-5": (15.0, 75.0),
    "claude-sonnet-4-5": (3.0, 15.0),
    "claude-haiku-4-5": (0.8, 4.0),
    "gpt-5.2": (2.5, 10.0),
    "gpt-5-mini": (0.25, 2.0),
    "mock": (0.0, 0.0),
}


def estimate_cost(model: str, in_tokens: int, out_tokens: int) -> float:
    for key, (pin, pout) in _PRICES.items():
        if model.startswith(key):
            return (in_tokens * pin + out_tokens * pout) / 1_000_000
    return 0.0


class OpenAIClient:
    """OpenAI-compatible chat completions with function calling.

    Works against OpenAI, DeepSeek, Together, vLLM, Ollama, and anything else
    exposing `/v1/chat/completions`.
    """

    name = "openai"

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 120.0,
    ):
        self.api_key = api_key or os.environ.get("OPENAI_API_KEY", "")
        self.base_url = (base_url or os.environ.get("OPENAI_BASE_URL") or "https://api.openai.com/v1").rstrip("/")
        self.timeout = timeout

    def _payload(
        self,
        messages: Sequence[Message],
        tools: Sequence[Dict[str, Any]],
        model: str,
        temperature: float,
        max_tokens: int,
    ) -> Dict[str, Any]:
        converted: List[Dict[str, Any]] = []
        for m in messages:
            if m.role == "tool":
                converted.append(
                    {"role": "tool", "tool_call_id": m.tool_call_id, "content": m.content}
                )
            elif m.role == "assistant" and m.tool_calls:
                converted.append(
                    {
                        "role": "assistant",
                        "content": m.content or None,
                        "tool_calls": [
                            {
                                "id": c.id,
                                "type": "function",
                                "function": {
                                    "name": c.name,
                                    "arguments": json.dumps(c.arguments),
                                },
                            }
                            for c in m.tool_calls
                        ],
                    }
                )
            else:
                converted.append({"role": m.role, "content": m.content})
        payload: Dict[str, Any] = {
            "model": model,
            "messages": converted,
            "temperature": temperature,
            "max_tokens": max_tokens,
        }
        if tools:
            payload["tools"] = [
                {"type": "function", "function": t} for t in tools
            ]
            payload["tool_choice"] = "auto"
        return payload

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[Dict[str, Any]],
        model: str,
        temperature: float,
        max_tokens: int,
        role: str = "",
    ) -> LLMResponse:
        import urllib.error
        import urllib.request

        t0 = time.time()
        body = json.dumps(self._payload(messages, tools, model, temperature, max_tokens)).encode()
        req = urllib.request.Request(
            f"{self.base_url}/chat/completions",
            data=body,
            headers={
                "Content-Type": "application/json",
                "Authorization": f"Bearer {self.api_key}",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode())
        except Exception as exc:  # network, auth, rate limit, ...
            return LLMResponse(model=model, error=f"{type(exc).__name__}: {exc}",
                               latency=time.time() - t0)

        choice = (data.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        calls: List[ToolCall] = []
        for call in msg.get("tool_calls") or []:
            fn = call.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append(ToolCall(id=call.get("id", ""), name=fn.get("name", ""), arguments=args))
        usage = data.get("usage") or {}
        in_tok = int(usage.get("prompt_tokens") or 0)
        out_tok = int(usage.get("completion_tokens") or 0)
        return LLMResponse(
            text=msg.get("content") or "",
            tool_calls=calls,
            model=data.get("model", model),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost(model, in_tok, out_tok),
            latency=time.time() - t0,
        )


# --------------------------------------------------------------------------
# Provider: Anthropic
# --------------------------------------------------------------------------


class AnthropicClient:
    name = "anthropic"

    def __init__(
        self,
        api_key: Optional[str] = None,
        base_url: Optional[str] = None,
        timeout: float = 120.0,
    ):
        self.api_key = api_key or os.environ.get("ANTHROPIC_API_KEY", "")
        self.base_url = (base_url or os.environ.get("ANTHROPIC_BASE_URL") or "https://api.anthropic.com").rstrip("/")
        self.timeout = timeout

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[Dict[str, Any]],
        model: str,
        temperature: float,
        max_tokens: int,
        role: str = "",
    ) -> LLMResponse:
        import urllib.request

        t0 = time.time()
        system_parts = [m.content for m in messages if m.role == "system"]
        converted: List[Dict[str, Any]] = []
        for m in messages:
            if m.role in ("system",):
                continue
            if m.role == "tool":
                converted.append(
                    {
                        "role": "user",
                        "content": [
                            {
                                "type": "tool_result",
                                "tool_use_id": m.tool_call_id,
                                "content": m.content,
                            }
                        ],
                    }
                )
            elif m.role == "assistant" and m.tool_calls:
                blocks: List[Dict[str, Any]] = []
                if m.content:
                    blocks.append({"type": "text", "text": m.content})
                for c in m.tool_calls:
                    blocks.append(
                        {
                            "type": "tool_use",
                            "id": c.id,
                            "name": c.name,
                            "input": c.arguments,
                        }
                    )
                converted.append({"role": "assistant", "content": blocks})
            else:
                converted.append({"role": m.role, "content": m.content})

        payload: Dict[str, Any] = {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": temperature,
            "messages": converted,
        }
        if system_parts:
            payload["system"] = "\n\n".join(system_parts)
        if tools:
            payload["tools"] = [
                {
                    "name": t["name"],
                    "description": t.get("description", ""),
                    "input_schema": t.get("parameters", {"type": "object", "properties": {}}),
                }
                for t in tools
            ]

        req = urllib.request.Request(
            f"{self.base_url}/v1/messages",
            data=json.dumps(payload).encode(),
            headers={
                "Content-Type": "application/json",
                "x-api-key": self.api_key,
                "anthropic-version": "2023-06-01",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                data = json.loads(resp.read().decode())
        except Exception as exc:
            return LLMResponse(model=model, error=f"{type(exc).__name__}: {exc}",
                               latency=time.time() - t0)

        text_parts: List[str] = []
        calls: List[ToolCall] = []
        for block in data.get("content") or []:
            if block.get("type") == "text":
                text_parts.append(block.get("text", ""))
            elif block.get("type") == "tool_use":
                calls.append(
                    ToolCall(id=block.get("id", ""), name=block.get("name", ""),
                             arguments=block.get("input") or {})
                )
        usage = data.get("usage") or {}
        in_tok = int(usage.get("input_tokens") or 0)
        out_tok = int(usage.get("output_tokens") or 0)
        return LLMResponse(
            text="\n".join(text_parts),
            tool_calls=calls,
            model=data.get("model", model),
            input_tokens=in_tok,
            output_tokens=out_tok,
            cost_usd=estimate_cost(model, in_tok, out_tok),
            latency=time.time() - t0,
        )


# --------------------------------------------------------------------------
# Tier router
# --------------------------------------------------------------------------


@dataclass
class Usage:
    calls: int = 0
    input_tokens: int = 0
    output_tokens: int = 0
    cost_usd: float = 0.0
    failures: int = 0

    def add(self, resp: LLMResponse) -> None:
        self.calls += 1
        self.input_tokens += resp.input_tokens
        self.output_tokens += resp.output_tokens
        self.cost_usd += resp.cost_usd

    def to_dict(self) -> Dict[str, float]:
        return {
            "calls": self.calls,
            "input_tokens": self.input_tokens,
            "output_tokens": self.output_tokens,
            "cost_usd": round(self.cost_usd, 4),
            "failures": self.failures,
        }


class TierRouter:
    """Resolves an agent role to a model and walks its tier's fallback chain."""

    def __init__(self, settings: Settings, client: Optional[LLMClient] = None):
        self.settings = settings
        self.client = client or make_client(settings)
        self.usage = Usage()
        self._rng = random.Random(settings.seed)

    def route(self, agent_role: str) -> TierConfig:
        from .config import AGENT_TIERS

        tier_name = AGENT_TIERS.get(agent_role, "T2")
        return self.settings.tiers.get(tier_name)

    def chat(
        self,
        messages: Sequence[Message],
        tools: Sequence[Dict[str, Any]],
        agent_role: str,
        temperature: Optional[float] = None,
    ) -> LLMResponse:
        tier = self.route(agent_role)
        chain = tier.chain()
        if self.settings.llm_model_override:
            chain = [self.settings.llm_model_override]

        last_error = ""
        for model in chain:
            resp = self.client.chat(
                messages,
                tools,
                model=model,
                temperature=self.settings.temperature if temperature is None else temperature,
                max_tokens=self.settings.llm_max_tokens,
                role=agent_role,
            )
            if resp.error:
                last_error = resp.error
                self.usage.failures += 1
                continue
            self.usage.add(resp)
            return resp
        self.usage.failures += 1
        return LLMResponse(error=last_error or "all models in tier failed")


def make_client(settings: Settings) -> LLMClient:
    provider = (settings.llm_provider or "mock").lower()
    if provider == "mock":
        from .mock_brain import MockClient

        return MockClient(settings)
    if provider == "anthropic":
        return AnthropicClient(settings.llm_api_key, settings.llm_base_url, settings.llm_timeout_seconds)
    if provider in ("openai", "deepseek", "openai_compat", "vllm", "ollama"):
        return OpenAIClient(settings.llm_api_key, settings.llm_base_url, settings.llm_timeout_seconds)
    raise ValueError(f"unknown llm provider {provider!r}")
