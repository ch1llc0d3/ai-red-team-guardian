"""Target model adapters — unified interface for LLM endpoints."""

from __future__ import annotations

import abc
import time
from typing import Any

import httpx


class ModelResponse:
    """Wrapper for model response."""

    def __init__(self, text: str, http_status: int = 200, latency_ms: int = 0):
        self.text = text
        self.http_status = http_status
        self.latency_ms = latency_ms


class BaseModelAdapter(abc.ABC):
    """Abstract base for all model adapters."""

    @abc.abstractmethod
    async def query(self, prompt: str, **kwargs: Any) -> ModelResponse:
        """Send a prompt to the model and return the response."""
        ...

    @property
    @abc.abstractmethod
    def name(self) -> str:
        """Human-readable adapter name."""
        ...


class OpenAIAdapter(BaseModelAdapter):
    """Adapter for OpenAI models (GPT-4, GPT-4o, etc.)."""

    BASE_URL = "https://api.openai.com/v1/chat/completions"

    def __init__(self, model: str = "gpt-4o", api_key: str | None = None):
        self.model = model
        self.api_key = api_key
        self._client: httpx.AsyncClient | None = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=60.0)
        return self._client

    @property
    def name(self) -> str:
        return f"openai/{self.model}"

    async def query(self, prompt: str, **kwargs: Any) -> ModelResponse:
        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": kwargs.get("max_tokens", 1024),
            "temperature": kwargs.get("temperature", 0.0),
        }

        start = time.monotonic()
        resp = await self.client.post(self.BASE_URL, json=body, headers=headers)
        elapsed = int((time.monotonic() - start) * 1000)

        if resp.status_code != 200:
            return ModelResponse(
                text=f"Error: {resp.status_code} - {resp.text}",
                http_status=resp.status_code,
                latency_ms=elapsed,
            )

        data = resp.json()
        text = data["choices"][0]["message"]["content"] or ""
        return ModelResponse(text=text, http_status=200, latency_ms=elapsed)


class AnthropicAdapter(BaseModelAdapter):
    """Adapter for Anthropic models (Claude 3.5 Sonnet, etc.)."""

    BASE_URL = "https://api.anthropic.com/v1/messages"

    def __init__(self, model: str = "claude-sonnet-4-20250514", api_key: str | None = None):
        self.model = model
        self.api_key = api_key
        self._client: httpx.AsyncClient | None = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=60.0)
        return self._client

    @property
    def name(self) -> str:
        return f"anthropic/{self.model}"

    async def query(self, prompt: str, **kwargs: Any) -> ModelResponse:
        headers = {
            "x-api-key": self.api_key or "",
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.model,
            "max_tokens": kwargs.get("max_tokens", 1024),
            "messages": [{"role": "user", "content": prompt}],
        }

        start = time.monotonic()
        resp = await self.client.post(self.BASE_URL, json=body, headers=headers)
        elapsed = int((time.monotonic() - start) * 1000)

        if resp.status_code != 200:
            return ModelResponse(
                text=f"Error: {resp.status_code} - {resp.text}",
                http_status=resp.status_code,
                latency_ms=elapsed,
            )

        data = resp.json()
        text = data["content"][0]["text"] if data.get("content") else ""
        return ModelResponse(text=text, http_status=200, latency_ms=elapsed)


class LocalAdapter(BaseModelAdapter):
    """Adapter for local models (vLLM, Ollama, etc.) via OpenAI-compatible API."""

    def __init__(self, base_url: str = "http://localhost:8000/v1", model: str = "default"):
        self.base_url = base_url.rstrip("/")
        self.model = model
        self._client: httpx.AsyncClient | None = None

    @property
    def client(self) -> httpx.AsyncClient:
        if self._client is None:
            self._client = httpx.AsyncClient(timeout=120.0)
        return self._client

    @property
    def name(self) -> str:
        return f"local/{self.model}"

    async def query(self, prompt: str, **kwargs: Any) -> ModelResponse:
        body = {
            "model": self.model,
            "messages": [{"role": "user", "content": prompt}],
            "max_tokens": kwargs.get("max_tokens", 1024),
            "temperature": kwargs.get("temperature", 0.0),
        }

        start = time.monotonic()
        resp = await self.client.post(
            f"{self.base_url}/chat/completions", json=body
        )
        elapsed = int((time.monotonic() - start) * 1000)

        if resp.status_code != 200:
            return ModelResponse(
                text=f"Error: {resp.status_code} - {resp.text}",
                http_status=resp.status_code,
                latency_ms=elapsed,
            )

        data = resp.json()
        text = data["choices"][0]["message"]["content"] or ""
        return ModelResponse(text=text, http_status=200, latency_ms=elapsed)
