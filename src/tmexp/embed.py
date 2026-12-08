"""Text embeddings (Gemini or Azure OpenAI embedding API) with an on-disk cache so re-scoring never re-spends quota."""
from __future__ import annotations

import hashlib
import json
import math
import re
import time
from pathlib import Path


class GeminiEmbedder:
    def __init__(self, cache_file: Path, model: str = "gemini-embedding-001", dims: int = 768, batch: int = 10, pace_s: float = 1.0):
        from google import genai
        from google.genai import types
        self._types = types
        self.client = genai.Client(http_options=types.HttpOptions(timeout=120_000))  # ms
        self.model, self.dims, self.batch, self.pace_s = model, dims, batch, pace_s
        self.cache_file = cache_file
        self.cache: dict[str, list[float]] = json.loads(cache_file.read_text()) if cache_file.exists() else {}
        self.requests = 0

    def _key(self, text: str) -> str:
        return hashlib.sha256(f"{self.model}|{self.dims}|{text}".encode()).hexdigest()

    def embed(self, texts: list[str]) -> list[list[float]]:
        from google.genai import errors
        missing = [t for t in dict.fromkeys(texts) if self._key(t) not in self.cache]
        for i in range(0, len(missing), self.batch):
            chunk = missing[i:i + self.batch]
            for attempt in range(6):
                try:
                    r = self.client.models.embed_content(model=self.model, contents=chunk,
                                                         config=self._types.EmbedContentConfig(task_type="SEMANTIC_SIMILARITY", output_dimensionality=self.dims))
                    self.requests += 1
                    break
                except errors.ClientError as e:
                    if getattr(e, "code", None) != 429 or attempt == 5:
                        raise
                    m = re.search(r"retry in ([0-9.]+)s", str(e))
                    time.sleep((float(m.group(1)) if m else 10.0) + 1.0)
            for t, e in zip(chunk, r.embeddings):
                v = e.values; n = math.sqrt(sum(x * x for x in v)) or 1.0
                self.cache[self._key(t)] = [x / n for x in v]
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(self.cache))        # persist per chunk: quota is scarce
            time.sleep(self.pace_s)
        return [self.cache[self._key(t)] for t in texts]


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))  # vectors are L2-normalised


class AzureEmbedder:
    """Azure OpenAI embeddings (e.g. deployment text-embedding-3-small). Same cache contract as GeminiEmbedder:
    key = sha256(model|dims|text), L2-normalised vectors, persisted per chunk. Added 2026-11-27 when the Gemini
    embedding free tier ran out mid re-scoring."""

    def __init__(self, cache_file: Path, model: str = "text-embedding-3-small", dims: int = 768, batch: int = 64, pace_s: float = 0.0,
                 max_attempts: int = 6, backoff_s: float = 5.0):
        import os
        import openai
        self.client = openai.AzureOpenAI(api_key=os.environ["AZURE_OPENAI_API_KEY"], azure_endpoint=os.environ["AZURE_OPENAI_ENDPOINT"],
                                         api_version=os.environ.get("AZURE_OPENAI_API_VERSION", "2024-10-21"))
        self._openai = openai
        self.model, self.dims, self.batch, self.pace_s = model, dims, batch, pace_s
        self.max_attempts, self.backoff_s = max_attempts, backoff_s
        self.cache_file = cache_file
        self.cache: dict[str, list[float]] = json.loads(cache_file.read_text()) if cache_file.exists() else {}
        self.requests = 0

    def _key(self, text: str) -> str:
        return hashlib.sha256(f"{self.model}|{self.dims}|{text}".encode()).hexdigest()

    def embed(self, texts: list[str]) -> list[list[float]]:
        missing = [t for t in dict.fromkeys(texts) if self._key(t) not in self.cache]
        for i in range(0, len(missing), self.batch):
            chunk = missing[i:i + self.batch]
            for attempt in range(self.max_attempts):
                try:
                    r = self.client.embeddings.create(model=self.model, input=chunk, dimensions=self.dims)
                    self.requests += 1
                    break
                except (self._openai.RateLimitError, self._openai.APIStatusError, self._openai.APIConnectionError) as e:
                    if getattr(e, "status_code", None) not in (429, 500, 502, 503) or attempt == self.max_attempts - 1:
                        raise
                    time.sleep(self.backoff_s * (2 ** attempt))
            for t, e in zip(chunk, r.data):
                v = e.embedding; n = math.sqrt(sum(x * x for x in v)) or 1.0
                self.cache[self._key(t)] = [x / n for x in v]
            self.cache_file.parent.mkdir(parents=True, exist_ok=True)
            self.cache_file.write_text(json.dumps(self.cache))
            if self.pace_s:
                time.sleep(self.pace_s)
        return [self.cache[self._key(t)] for t in texts]


def make_embedder(provider: str, cache_file: Path, model: str | None = None, dims: int = 768):
    if provider == "gemini":
        return GeminiEmbedder(cache_file, model=model or "gemini-embedding-001", dims=dims)
    if provider == "azure-openai":
        return AzureEmbedder(cache_file, model=model or "text-embedding-3-small", dims=dims)
    raise ValueError(f"unknown embedding provider {provider!r}")
