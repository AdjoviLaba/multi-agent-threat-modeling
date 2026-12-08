"""Minimal LLM provider layer. Real providers: Anthropic SDK (streaming), Gemini (google-genai), OpenAI / Azure OpenAI (openai SDK). Mock providers for dry runs."""
from __future__ import annotations

import json
import time
from dataclasses import dataclass, asdict
from typing import Any


@dataclass
class Completion:
    text: str
    model: str
    stop_reason: str | None
    stop_details: dict | None
    input_tokens: int | None
    output_tokens: int | None
    cache_read_input_tokens: int | None
    latency_s: float
    request_id: str | None
    error: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


class MockProvider:
    """mock-oracle returns the reference threat model as JSON; mock-empty returns an empty list;
    mock-garbage returns non-JSON text. `reference` is injected by the runner per scenario."""

    def __init__(self, mode: str):
        self.mode = mode
        self.reference: list[dict] | None = None

    def complete(self, prompt: str, **_: Any) -> Completion:
        if self.mode == "mock-oracle":
            text = json.dumps(self.reference or [], indent=1)
        elif self.mode == "mock-empty":
            text = "[]"
        else:
            text = "I cannot produce a threat model for this input."
        return Completion(text=text, model=self.mode, stop_reason="end_turn", stop_details=None, input_tokens=None,
                          output_tokens=None, cache_read_input_tokens=None, latency_s=0.0, request_id=None)


class AnthropicProvider:
    def __init__(self, model: str, effort: str = "medium", max_tokens: int = 32000):
        import anthropic  # imported lazily so mock runs need no credentials
        self._anthropic = anthropic
        self.client = anthropic.Anthropic()  # ANTHROPIC_API_KEY from the environment / .env
        self.model, self.effort, self.max_tokens = model, effort, max_tokens

    def complete(self, prompt: str, **_: Any) -> Completion:
        a = self._anthropic
        t0 = time.time()
        try:
            with self.client.messages.stream(
                model=self.model,
                max_tokens=self.max_tokens,
                output_config={"effort": self.effort},
                messages=[{"role": "user", "content": prompt}],
            ) as stream:
                msg = stream.get_final_message()
        except (a.RateLimitError, a.APIStatusError, a.APIConnectionError) as e:
            return Completion(text="", model=self.model, stop_reason=None, stop_details=None, input_tokens=None,
                              output_tokens=None, cache_read_input_tokens=None, latency_s=time.time() - t0,
                              request_id=None, error=f"{type(e).__name__}: {e}")
        text = "".join(b.text for b in msg.content if b.type == "text")
        sd = None
        if msg.stop_reason == "refusal" and getattr(msg, "stop_details", None):
            sd = {"category": msg.stop_details.category, "explanation": msg.stop_details.explanation}
        u = msg.usage
        return Completion(text=text, model=msg.model, stop_reason=msg.stop_reason, stop_details=sd,
                          input_tokens=u.input_tokens, output_tokens=u.output_tokens,
                          cache_read_input_tokens=getattr(u, "cache_read_input_tokens", None),
                          latency_s=time.time() - t0, request_id=getattr(msg, "_request_id", None))


class GeminiProvider:
    """Gemini Developer API via the google-genai SDK. Reads GOOGLE_API_KEY (or GEMINI_API_KEY)."""

    def __init__(self, model: str, max_tokens: int = 32000, temperature: float = 0.0, seed: int | None = 42,
                 thinking_level: str | None = None, max_attempts: int = 5, backoff_s: float = 15.0):
        from google import genai
        from google.genai import errors, types
        self._errors, self._types = errors, types
        self.client = genai.Client(http_options=types.HttpOptions(timeout=120_000))  # api key from the environment; timeout in ms
        self.model, self.max_tokens, self.temperature, self.seed = model, max_tokens, temperature, seed
        self.thinking_level = thinking_level
        self.max_attempts, self.backoff_s = max_attempts, backoff_s

    def complete(self, prompt: str, **_: Any) -> Completion:
        t = self._types
        cfg = t.GenerateContentConfig(temperature=self.temperature, max_output_tokens=self.max_tokens, seed=self.seed)
        if self.thinking_level:
            cfg.thinking_config = t.ThinkingConfig(thinking_level=self.thinking_level)
        t0 = time.time()
        err = None
        for attempt in range(self.max_attempts):
            try:
                resp = self.client.models.generate_content(model=self.model, contents=prompt, config=cfg)
                break
            except (self._errors.ClientError, self._errors.ServerError, self._errors.APIError) as e:
                code = getattr(e, "code", None)
                err = f"{type(e).__name__} {code}: {str(getattr(e, 'message', e))[:300]}"
                # 429 = quota / rate limit, 503 = high demand: back off and retry; anything else is final
                if code not in (429, 503) or attempt == self.max_attempts - 1:
                    return Completion(text="", model=self.model, stop_reason=None, stop_details=None, input_tokens=None,
                                      output_tokens=None, cache_read_input_tokens=None, latency_s=time.time() - t0,
                                      request_id=None, error=err)
                time.sleep(self.backoff_s * (2 ** attempt))
        cand = resp.candidates[0] if resp.candidates else None
        finish = str(cand.finish_reason.name if cand and cand.finish_reason else None)
        text = resp.text or "" if cand else ""
        details = None
        if cand and finish == "SAFETY":
            details = {"safety_ratings": [r.model_dump() for r in (cand.safety_ratings or [])]}
        u = resp.usage_metadata
        return Completion(text=text, model=getattr(resp, "model_version", None) or self.model, stop_reason=finish, stop_details=details,
                          input_tokens=u.prompt_token_count if u else None,
                          output_tokens=((u.candidates_token_count or 0) + (u.thoughts_token_count or 0)) if u else None,
                          cache_read_input_tokens=u.cached_content_token_count if u else None,
                          latency_s=time.time() - t0, request_id=getattr(resp, "response_id", None))


class OpenAICompatProvider:
    """OpenAI or Azure OpenAI chat completions (openai SDK). Azure reads AZURE_OPENAI_API_KEY, AZURE_OPENAI_ENDPOINT,
    AZURE_OPENAI_API_VERSION (default 2024-10-21); `model` is the Azure DEPLOYMENT name. Plain OpenAI reads OPENAI_API_KEY."""

    def __init__(self, model: str, azure: bool = False, max_tokens: int = 32000, temperature: float = 0.0, seed: int | None = 42,
                 max_attempts: int = 5, backoff_s: float = 15.0):
        import os
        import openai
        self._openai = openai
        if azure:
            self.client = openai.AzureOpenAI(api_key=os.environ.get("AZURE_OPENAI_API_KEY"),
                                             azure_endpoint=os.environ.get("AZURE_OPENAI_ENDPOINT"),
                                             api_version=os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21"))
        else:
            self.client = openai.OpenAI()  # OPENAI_API_KEY
        self.model, self.max_tokens, self.temperature, self.seed = model, max_tokens, temperature, seed
        self.max_attempts, self.backoff_s = max_attempts, backoff_s
        self.dropped_params: list[str] = []   # sampling parameters the deployment rejected (e.g. gpt-6-sol: temperature, seed)

    def complete(self, prompt: str, **_: Any) -> Completion:
        o = self._openai
        t0 = time.time()
        kwargs: dict[str, Any] = {"model": self.model, "messages": [{"role": "user", "content": prompt}],
                                  "max_completion_tokens": self.max_tokens}
        if self.temperature is not None and "temperature" not in self.dropped_params:
            kwargs["temperature"] = self.temperature
        if self.seed is not None and "seed" not in self.dropped_params:
            kwargs["seed"] = self.seed
        for attempt in range(self.max_attempts):
            try:
                r = self.client.chat.completions.create(**kwargs)
                break
            except o.BadRequestError as e:
                msg = str(e)
                # reasoning models reject sampling parameters: drop them for the rest of this provider's life and retry;
                # the drop is recorded in every Completion's stop_details so the run folder shows the real sampling settings
                if "temperature" in msg and "temperature" in kwargs:
                    kwargs.pop("temperature"); kwargs.pop("seed", None)
                    self.dropped_params = sorted(set(self.dropped_params) | {"temperature", "seed"}); continue
                return Completion(text="", model=self.model, stop_reason=None, stop_details=None, input_tokens=None, output_tokens=None,
                                  cache_read_input_tokens=None, latency_s=time.time() - t0, request_id=None, error=f"BadRequestError: {msg[:300]}")
            except (o.RateLimitError, o.APIStatusError, o.APIConnectionError) as e:
                code = getattr(e, "status_code", None)
                err = f"{type(e).__name__} {code}: {str(e)[:300]}"
                if code not in (429, 500, 502, 503) or attempt == self.max_attempts - 1:
                    return Completion(text="", model=self.model, stop_reason=None, stop_details=None, input_tokens=None, output_tokens=None,
                                      cache_read_input_tokens=None, latency_s=time.time() - t0, request_id=None, error=err)
                time.sleep(self.backoff_s * (2 ** attempt))
        ch = r.choices[0] if r.choices else None
        u = r.usage
        details = None
        if ch and ch.finish_reason == "content_filter":
            details = {"content_filter": True}
        if self.dropped_params:
            details = dict(details or {}, sampling_params_rejected_by_model=self.dropped_params, effective_temperature="model default")
        cached = getattr(getattr(u, "prompt_tokens_details", None), "cached_tokens", None) if u else None
        return Completion(text=(ch.message.content or "") if ch else "", model=getattr(r, "model", None) or self.model,
                          stop_reason=ch.finish_reason if ch else None, stop_details=details,
                          input_tokens=u.prompt_tokens if u else None, output_tokens=u.completion_tokens if u else None,
                          cache_read_input_tokens=cached, latency_s=time.time() - t0, request_id=getattr(r, "id", None))


def make_provider(name: str, **kw: Any):
    if name.startswith("mock-"):
        return MockProvider(name)
    if name == "anthropic":
        return AnthropicProvider(**{k: v for k, v in kw.items() if k in ("model", "effort", "max_tokens")})
    if name == "gemini":
        return GeminiProvider(**{k: v for k, v in kw.items() if k in ("model", "max_tokens", "temperature", "seed", "thinking_level")})
    if name in ("openai", "azure-openai"):
        return OpenAICompatProvider(azure=(name == "azure-openai"), **{k: v for k, v in kw.items() if k in ("model", "max_tokens", "temperature", "seed")})
    raise ValueError(f"unknown provider {name!r}")
