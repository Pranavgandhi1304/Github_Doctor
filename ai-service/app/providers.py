"""Configurable LLM provider clients with retry/backoff on rate limits."""

import asyncio
import httpx

from app.config import Settings


class RateLimitError(Exception):
    def __init__(self, retry_after: float = 2.0) -> None:
        super().__init__("LLM provider rate-limited")
        self.retry_after = retry_after


class LLMUnavailableError(Exception):
    pass


async def call_llm_provider(system_prompt: str, user_prompt: str, settings: Settings) -> str:
    provider = settings.llm_provider.strip().lower()
    if provider == "disabled" or not settings.llm_api_key:
        raise LLMUnavailableError("LLM provider is disabled or missing LLM_API_KEY")

    timeout = float(settings.llm_timeout_seconds)

    if provider in ("openai", "openai_compatible"):
        base = settings.llm_base_url.rstrip("/") if settings.llm_base_url else "https://api.openai.com/v1"
        url = f"{base}/chat/completions"
        headers = {
            "Authorization": f"Bearer {settings.llm_api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": settings.llm_model,
            "temperature": 0.1,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
        }
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.post(url, headers=headers, json=body)
        if resp.status_code == 429:
            retry_after = float(resp.headers.get("Retry-After", "2"))
            raise RateLimitError(min(retry_after, 15.0))
        if resp.status_code >= 400:
            raise LLMUnavailableError(f"OpenAI-compatible error {resp.status_code}")
        return resp.json()["choices"][0]["message"]["content"]

    if provider == "anthropic":
        url = (settings.llm_base_url.rstrip("/") if settings.llm_base_url else "https://api.anthropic.com") + "/v1/messages"
        headers = {
            "x-api-key": settings.llm_api_key,
            "anthropic-version": "2023-06-01",
            "Content-Type": "application/json",
        }
        body = {
            "model": settings.llm_model,
            "max_tokens": 900,
            "temperature": 0.1,
            "system": system_prompt,
            "messages": [{"role": "user", "content": user_prompt}],
        }
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.post(url, headers=headers, json=body)
        if resp.status_code == 429:
            retry_after = float(resp.headers.get("Retry-After", "2"))
            raise RateLimitError(min(retry_after, 15.0))
        if resp.status_code >= 400:
            raise LLMUnavailableError(f"Anthropic error {resp.status_code}")
        return resp.json()["content"][0]["text"]

    if provider == "gemini":
        base = settings.llm_base_url.rstrip("/") if settings.llm_base_url else "https://generativelanguage.googleapis.com/v1beta"
        url = f"{base}/models/{settings.llm_model}:generateContent"
        headers = {
            "x-goog-api-key": settings.llm_api_key,
            "Content-Type": "application/json",
        }
        body = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {"temperature": 0.1, "responseMimeType": "application/json"},
        }
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            resp = await client.post(url, headers=headers, json=body)
        if resp.status_code == 429:
            retry_after = float(resp.headers.get("Retry-After", "2"))
            raise RateLimitError(min(retry_after, 15.0))
        if resp.status_code >= 400:
            raise LLMUnavailableError(f"Gemini error {resp.status_code}")
        return resp.json()["candidates"][0]["content"]["parts"][0]["text"]

    raise LLMUnavailableError(f"Unsupported LLM provider: {provider}")


async def call_with_rate_limit_retry(
    system_prompt: str,
    user_prompt: str,
    settings: Settings,
    max_retries: int = 3,
    caller=call_llm_provider,
) -> str:
    delay = 1.0
    for attempt in range(max_retries + 1):
        try:
            return await caller(system_prompt, user_prompt, settings)
        except RateLimitError as exc:
            if attempt >= max_retries:
                raise
            await asyncio.sleep(max(delay, exc.retry_after))
            delay = min(delay * 2, 16.0)
    raise LLMUnavailableError("Exhausted retries")
