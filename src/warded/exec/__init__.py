"""Execution: run fragments, federate, shape results. Owner: WP-5."""

from warded.exec.executor import ExecutorImpl
from warded.exec.shaping import shape_result

__all__ = ["ExecutorImpl", "shape_result"]
