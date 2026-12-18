"""Governance: grants, masks, row rules, the single enforcement point. Owner: WP-4.

Only this package may call ``warded.ir.seal_governed`` (a contract test enforces it).
"""

from warded.policy.engine import PolicyEngineImpl, build_policy_engine

__all__ = ["PolicyEngineImpl", "build_policy_engine"]
