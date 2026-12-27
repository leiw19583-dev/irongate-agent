"""Hybrid BM25 + Dense Vector RRF Retriever with lightweight Reranker and exact citations."""

from __future__ import annotations

import hashlib
import math
import re
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from app.rag.chunker import LineAwareMarkdownChunker, ManualChunk

# Matches exact industrial codes like ALM-MAG-001, CRANE-01, 40003, or English words
_CODE_OR_WORD_RE = re.compile(r"[a-zA-Z]+(?:[-_][a-zA-Z0-9]+)+|[a-zA-Z0-9_]+")
_EXACT_ID_RE = re.compile(r"\b(?:ALM-[A-Z]+-\d+|CRANE-\d+|GATE-\d+|SILO-\d+|4000\d|M-\d+)\b", re.I)
_CJK_RUN_RE = re.compile(r"[\u4e00-\u9fff]+")


def tokenize_mixed(text: str) -> list[str]:
    """Mixed industrial tokenizer preserving exact codes/registers + Chinese unigrams/bigrams."""
    tokens: list[str] = []
    lower = text.lower()

    for match in _CODE_OR_WORD_RE.finditer(lower):
        tok = match.group(0)
        tokens.append(tok)
        if "-" in tok:
            tokens.extend(part for part in tok.split("-") if part)

    for cjk_match in _CJK_RUN_RE.finditer(text):
        run = cjk_match.group(0)
        for ch in run:
            tokens.append(ch)
        for i in range(len(run) - 1):
            tokens.append(run[i : i + 2])

    return tokens


class BaseEmbedder(ABC):
    """Pluggable embedding interface (default offline n-gram dense embedder; API-ready)."""

    @abstractmethod
    def embed(self, text: str) -> list[float]:
        """Return an L2-normalized dense embedding vector for text."""


class CharNGramDenseEmbedder(BaseEmbedder):
    """Zero-dependency deterministic hashed character n-gram dense embedder."""

    def __init__(self, dims: int = 384) -> None:
        self.dims = dims

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dims
        cleaned = re.sub(r"\s+", " ", text.lower()).strip()
        if not cleaned:
            return vec

        features = list(tokenize_mixed(cleaned))
        for n in (2, 3):
            for i in range(max(0, len(cleaned) - n + 1)):
                features.append(f"ng:{cleaned[i : i + n]}")

        for feat in features:
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            val = int.from_bytes(digest, "little")
            idx = val % self.dims
            sign = 1.0 if (val >> 16) & 1 else -1.0
            vec[idx] += sign

        norm = math.sqrt(sum(x * x for x in vec))
        if norm > 0.0:
            vec = [x / norm for x in vec]
        return vec


def _cosine_similarity(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b))


class BM25OkapiIndex:
    """Pure-Python Okapi BM25 index excelling at exact alarm codes and register numbers."""

    def __init__(self, docs_tokens: list[list[str]], k1: float = 1.5, b: float = 0.75) -> None:
        self.k1 = k1
        self.b = b
        self.doc_count = len(docs_tokens)
        self.doc_lens = [len(toks) for toks in docs_tokens]
        self.avgdl = (sum(self.doc_lens) / self.doc_count) if self.doc_count else 1.0
        self.term_freqs = [Counter(toks) for toks in docs_tokens]

        df: Counter[str] = Counter()
        for tf in self.term_freqs:
            for term in tf:
                df[term] += 1

        self.idf: dict[str, float] = {
            term: math.log(1.0 + (self.doc_count - freq + 0.5) / (freq + 0.5))
            for term, freq in df.items()
        }

    def score_all(self, query_tokens: list[str]) -> list[float]:
        scores = [0.0] * self.doc_count
        if not query_tokens or self.doc_count == 0:
            return scores
        for idx, tf in enumerate(self.term_freqs):
            dl = self.doc_lens[idx]
            denom_norm = self.k1 * (1.0 - self.b + self.b * (dl / self.avgdl))
            total = 0.0
            for qtok in query_tokens:
                f = tf.get(qtok, 0)
                if f == 0:
                    continue
                idf = self.idf.get(qtok, 0.0)
                total += idf * (f * (self.k1 + 1.0)) / (f + denom_norm)
            scores[idx] = total
        return scores


@dataclass(frozen=True)
class RetrievalHit:
    chunk_id: str
    source_file: str
    section_title: str
    citation: str
    snippet: str
    bm25_score: float
    vector_score: float
    rrf_score: float
    rerank_score: float

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


class HybridManualRetriever:
    """Hybrid BM25 + Vector RRF + Reranker over desensitized Markdown SOP manuals."""

    def __init__(
        self,
        manuals_dir: Path,
        *,
        embedder: BaseEmbedder | None = None,
        rrf_k: int = 60,
    ) -> None:
        self.manuals_dir = manuals_dir
        self.embedder = embedder or CharNGramDenseEmbedder()
        self.rrf_k = rrf_k
        self.chunker = LineAwareMarkdownChunker()
        self.chunks: list[ManualChunk] = []
        self._bm25: BM25OkapiIndex | None = None
        self._vectors: list[list[float]] = []
        self.rebuild_index()

    def rebuild_index(self) -> int:
        self.chunks = self.chunker.chunk_directory(self.manuals_dir)
        tokenized = [tokenize_mixed(chunk.text) for chunk in self.chunks]
        self._bm25 = BM25OkapiIndex(tokenized)
        self._vectors = [self.embedder.embed(chunk.text) for chunk in self.chunks]
        return len(self.chunks)

    def search(
        self,
        query: str,
        *,
        top_k: int = 3,
        mode: str = "hybrid",
    ) -> list[RetrievalHit]:
        if not self.chunks or self._bm25 is None:
            return []

        safe_k = max(1, min(top_k, len(self.chunks)))
        q_tokens = tokenize_mixed(query)
        q_vec = self.embedder.embed(query)
        exact_ids = {m.group(0).lower() for m in _EXACT_ID_RE.finditer(query)}

        bm25_scores = self._bm25.score_all(q_tokens)
        vec_scores = [_cosine_similarity(q_vec, doc_vec) for doc_vec in self._vectors]

        bm25_order = sorted(range(len(self.chunks)), key=lambda i: bm25_scores[i], reverse=True)
        vec_order = sorted(range(len(self.chunks)), key=lambda i: vec_scores[i], reverse=True)
        bm25_ranks = {idx: rank for rank, idx in enumerate(bm25_order, start=1)}
        vec_ranks = {idx: rank for rank, idx in enumerate(vec_order, start=1)}

        candidates: list[RetrievalHit] = []
        for idx, chunk in enumerate(self.chunks):
            b_score = bm25_scores[idx]
            v_score = vec_scores[idx]
            rrf = (1.0 / (self.rrf_k + bm25_ranks[idx])) + (1.0 / (self.rrf_k + vec_ranks[idx]))

            # Lightweight cross-feature reranker: boost exact industrial codes & header overlap
            lower_text = chunk.text.lower()
            lower_title = f"{chunk.doc_title} {chunk.section_title}".lower()
            exact_boost = 0.0
            for cid in exact_ids:
                if cid in lower_text:
                    exact_boost += 0.35
                if cid in lower_title:
                    exact_boost += 0.25

            title_overlap = sum(1 for tok in set(q_tokens) if len(tok) >= 2 and tok in lower_title)
            title_boost = min(0.20, title_overlap * 0.04)

            if mode == "bm25":
                final_score = b_score
            elif mode == "vector":
                final_score = v_score
            else:
                final_score = rrf * 10.0 + exact_boost + title_boost + max(0.0, v_score) * 0.15

            candidates.append(
                RetrievalHit(
                    chunk_id=chunk.chunk_id,
                    source_file=chunk.source_file,
                    section_title=chunk.section_title,
                    citation=chunk.citation,
                    snippet=chunk.text[:360],
                    bm25_score=round(b_score, 4),
                    vector_score=round(v_score, 4),
                    rrf_score=round(rrf, 6),
                    rerank_score=round(final_score, 4),
                )
            )

        candidates.sort(key=lambda h: h.rerank_score, reverse=True)
        return candidates[:safe_k]

    def compare_modes(self, query: str, top_k: int = 3) -> dict[str, list[dict[str, Any]]]:
        return {
            "bm25": [h.to_dict() for h in self.search(query, top_k=top_k, mode="bm25")],
            "vector": [h.to_dict() for h in self.search(query, top_k=top_k, mode="vector")],
            "hybrid": [h.to_dict() for h in self.search(query, top_k=top_k, mode="hybrid")],
        }
