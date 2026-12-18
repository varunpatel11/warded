"""Baseline predictors for bird_runner.

Every predictor has the signature ``(question, evidence, db_id, schema_text) -> sql``.

- ``oracle_predict``: harness self-test. With ``ORACLE=1`` it returns the gold SQL of the
  example being evaluated, so a correct harness scores 100% EX. Otherwise it raises.
- ``agent_adapter_predict``: stub showing where the project's own agent plugs in.
"""

from __future__ import annotations

import os

import bird_runner


def oracle_predict(question: str, evidence: str, db_id: str, schema_text: str) -> str:
    """Return the gold SQL when ORACLE=1 (self-test only); otherwise refuse."""
    if os.environ.get("ORACLE") != "1":
        raise NotImplementedError(
            "oracle_predict is a harness self-test: set ORACLE=1 to return gold SQL, "
            "or pass --predictor <module:function> for a real predictor."
        )
    ex = bird_runner.current_example()
    if ex is None:
        raise RuntimeError("oracle_predict must be called from bird_runner.evaluate()")
    return ex.gold_sql


def agent_adapter_predict(question: str, evidence: str, db_id: str, schema_text: str) -> str:
    """Adapter stub: wire the project's agent here and return one SQLite query string.

    Sketch (names are placeholders until the package API settles):

        from <package> import Agent, SQLiteSource

        agent = _AGENTS.setdefault(db_id, Agent(source=SQLiteSource(path_for(db_id))))
        answer = agent.ask(question, context=evidence, schema=schema_text)
        return answer.sql            # the SQL the agent compiled, not its result rows

    Rules for a fair score:
    - Use only ``question``, ``evidence``, ``db_id`` and ``schema_text`` (or the DB itself,
      read-only via ``bird_runner.db_path``). Never read ``bird_runner.current_example()``.
    - Return SQLite SQL; the runner executes it and compares rows with the gold result.
    """
    raise NotImplementedError("agent_adapter_predict: plug the project's agent in here")
