"""BM25 ranking, standard library only. Owner: WP-3.

Documents: one per relation (name, description, synonyms, instructions, column names)
and one per semantic field (``address.field``: name, label, description, synonyms).
Tokenizer: lowercase, split on non-alphanumerics and snake_case, drop a trailing
plural ``s``. Parameters k1 = 1.2, b = 0.75. Ties break by name.

The leaf name of each document (relation or field name) is indexed twice, so a name
match outranks a passing mention in a description. Hidden semantic fields are not
indexed. The index is immutable after construction and safe for concurrent searches.

``build_index(..., hidden=...)`` leaves out the columns and fields a role may not see
(restricted tags). The service builds one such index per role that has any: a hidden
column must not match a query, show in a snippet, or shift a score (term frequencies,
document lengths and IDF are all computed without it).
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Callable, Iterable
from typing import Literal

from warded.contracts import SearchHit
from warded.interfaces import Catalog, SemanticRegistry, Visibility
from warded.types import NamespacePath, Relation, RelationKind, format_part, split_path

__all__ = ["BM25Index", "build_index", "tokenize"]

K1 = 1.2
B = 0.75
_SPLIT = re.compile(r"[^0-9a-z]+")
_SNIPPET = 200

DocKind = RelationKind | Literal["field"]


def tokenize(text: str) -> list[str]:
    out: list[str] = []
    for tok in _SPLIT.split(text.lower()):
        if not tok:
            continue
        if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
            tok = tok[:-1]
        out.append(tok)
    return out


def _path_of(name: str) -> NamespacePath:
    return NamespacePath(split_path(name)[:4])


class BM25Index:
    """Implements ``warded.interfaces.SearchIndex``."""

    def __init__(self, documents: list[tuple[str, RelationKind | Literal["field"], str]]) -> None:
        """``documents``: (name, kind, text) triples."""
        self._docs: list[tuple[str, DocKind, NamespacePath, Counter[str], int, str | None]] = []
        df: Counter[str] = Counter()
        for name, kind, text in documents:
            leaf = split_path(name)[-1]
            tokens = tokenize(leaf) * 2 + tokenize(text)
            tf = Counter(tokens)
            df.update(tf.keys())
            snippet = " ".join(text.split())[:_SNIPPET] or None
            self._docs.append((name, kind, _path_of(name), tf, len(tokens), snippet))
        n = len(self._docs)
        self._idf = {t: math.log((n - c + 0.5) / (c + 0.5) + 1.0) for t, c in df.items()}
        self._avgdl = (sum(d[4] for d in self._docs) / n) if n else 0.0

    def search(
        self,
        query: str,
        *,
        visible: Visibility,
        kinds: frozenset[RelationKind | Literal["field"]] | None,
        limit: int,
    ) -> list[SearchHit]:
        terms = list(dict.fromkeys(tokenize(query)))
        if not terms or limit < 1:
            return []
        scored: list[tuple[float, str, DocKind, str | None]] = []
        for name, kind, path, tf, length, snippet in self._docs:
            if kinds is not None and kind not in kinds:
                continue
            score = 0.0
            norm = K1 * (1 - B + B * length / self._avgdl) if self._avgdl else K1
            for t in terms:
                f = tf.get(t, 0)
                if f:
                    score += self._idf[t] * f * (K1 + 1) / (f + norm)
            if score <= 0.0 or not visible(path):
                continue
            scored.append((score, name, kind, snippet))
        scored.sort(key=lambda x: (-x[0], x[1]))
        return [
            SearchHit(name=name, kind=kind, score=round(score, 6), snippet=snippet, queryable=False)
            for score, name, kind, snippet in scored[:limit]
        ]


HiddenNames = Callable[[Relation], frozenset[str]]
"""Lower-cased columns (physical relation) or fields (model dataset) to leave out."""


def _relation_text(rel: Relation, extra: Iterable[str], hidden: frozenset[str]) -> str:
    columns = " ".join(c.name for c in rel.columns if c.name.lower() not in hidden)
    parts = [rel.description or "", *extra, columns]
    return ". ".join(p for p in parts if p)


def build_index(
    catalog: Catalog, registry: SemanticRegistry, *, hidden: HiddenNames | None = None
) -> BM25Index:
    """Index every catalog relation and every semantic object once (by address), without
    the columns and fields ``hidden`` names."""
    docs: list[tuple[str, DocKind, str]] = []
    seen: set[str] = set()
    semantic = {r.address: r for r in registry.relations()}
    for rel in [*registry.relations(), *catalog.relations()]:
        key = str(rel.address)
        if key in seen:
            continue
        seen.add(key)
        rel = semantic.get(rel.address, rel)
        left_out = hidden(rel) if hidden is not None else frozenset()
        extra: list[str] = []
        if rel.kind is RelationKind.METRIC:
            mv = registry.metric(rel.address)
            extra = [*mv.synonyms, mv.instructions or ""]
        elif rel.kind is RelationKind.MODEL:
            dv = registry.dataset(rel.address)
            extra = [*dv.synonyms, dv.instructions or ""]
            for f in dv.fields:
                if f.hidden or f.name.lower() in left_out:
                    continue
                text = ". ".join(p for p in (f.description or "", *f.synonyms) if p)
                docs.append((f"{key}.{format_part(f.name)}", "field", text))
        docs.append((key, rel.kind, _relation_text(rel, extra, left_out)))
    return BM25Index(docs)
