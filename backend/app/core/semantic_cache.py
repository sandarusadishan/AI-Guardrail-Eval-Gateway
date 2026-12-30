"""Semantic Cache — serves semantically similar prompts in milliseconds at $0 LLM cost.

Uses lightweight char/word n-gram cosine similarity out-of-the-box (zero external ML downloads)
so queries like "Linen shirt kiyada?" and "Linen shirt eka kiyada?" hit the cache instantly.
"""

from __future__ import annotations

import math
import re
import time
from collections import Counter
from dataclasses import dataclass


def _tokenize_vector(text: str) -> Counter[str]:
    """Build a normalized hybrid word + character 3-gram vector for English & Singlish."""
    cleaned = re.sub(r"[^\w\s]", " ", text.lower()).strip()
    cleaned = re.sub(r"\s+", " ", cleaned)
    if not cleaned:
        return Counter()

    tokens: list[str] = []
    words = cleaned.split(" ")
    for w in words:
        if len(w) >= 2:
            tokens.append(f"w:{w}")
    # Character 3-grams capture Singlish spelling variations (e.g., kiyada / keeyada)
    padded = f" {cleaned} "
    for i in range(len(padded) - 2):
        tokens.append(f"c:{padded[i:i+3]}")
    return Counter(tokens)


def _cosine_similarity(vec_a: Counter[str], vec_b: Counter[str]) -> float:
    if not vec_a or not vec_b:
        return 0.0
    common = set(vec_a.keys()) & set(vec_b.keys())
    if not common:
        return 0.0
    dot = sum(vec_a[k] * vec_b[k] for k in common)
    norm_a = math.sqrt(sum(v * v for v in vec_a.values()))
    norm_b = math.sqrt(sum(v * v for v in vec_b.values()))
    if norm_a == 0.0 or norm_b == 0.0:
        return 0.0
    return dot / (norm_a * norm_b)


@dataclass
class CacheEntry:
    prompt_text: str
    vector: Counter[str]
    response_content: str
    model: str
    created_at: float
    hits: int = 0


@dataclass
class CacheLookupResult:
    hit: bool
    similarity: float = 0.0
    response_content: str = ""
    matched_prompt: str = ""
    original_model: str = ""


class SemanticCache:
    """In-memory TTL semantic cache with cosine similarity matching."""

    def __init__(
        self,
        enabled: bool = True,
        similarity_threshold: float = 0.80,
        ttl_seconds: int = 3600,
        max_entries: int = 500,
    ) -> None:
        self.enabled = enabled
        self.similarity_threshold = similarity_threshold
        self.ttl_seconds = ttl_seconds
        self.max_entries = max_entries
        self._entries: list[CacheEntry] = []

    def _evict_expired(self) -> None:
        now = time.time()
        self._entries = [
            e for e in self._entries if (now - e.created_at) < self.ttl_seconds
        ]

    def lookup(self, prompt_text: str) -> CacheLookupResult:
        if not self.enabled or not prompt_text.strip():
            return CacheLookupResult(hit=False)

        self._evict_expired()
        query_vec = _tokenize_vector(prompt_text)
        best_entry: CacheEntry | None = None
        best_sim = 0.0

        for entry in self._entries:
            sim = _cosine_similarity(query_vec, entry.vector)
            if sim > best_sim:
                best_sim = sim
                best_entry = entry

        if best_entry and best_sim >= self.similarity_threshold:
            best_entry.hits += 1
            return CacheLookupResult(
                hit=True,
                similarity=round(best_sim, 3),
                response_content=best_entry.response_content,
                matched_prompt=best_entry.prompt_text,
                original_model=best_entry.model,
            )

        return CacheLookupResult(hit=False, similarity=round(best_sim, 3))

    def store(self, prompt_text: str, response_content: str, model: str) -> None:
        if not self.enabled or not prompt_text.strip() or not response_content.strip():
            return
        self._evict_expired()
        if len(self._entries) >= self.max_entries:
            self._entries.pop(0)
        self._entries.append(
            CacheEntry(
                prompt_text=prompt_text,
                vector=_tokenize_vector(prompt_text),
                response_content=response_content,
                model=model,
                created_at=time.time(),
            )
        )

    def clear(self) -> None:
        self._entries.clear()

    def stats(self) -> dict[str, int]:
        self._evict_expired()
        return {
            "entries": len(self._entries),
            "total_hits": sum(e.hits for e in self._entries),
        }
