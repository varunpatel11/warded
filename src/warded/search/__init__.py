"""Optional glossary search over model and catalog descriptions. Owner: WP-3."""

from warded.search.bm25 import BM25Index, build_index

__all__ = ["BM25Index", "build_index"]
