"""Run an eval suite from the command line. Owner: WP-7.

    uv run python -m warded.evals semantic   --project demo
    uv run python -m warded.evals governance --project demo --report reports/governance.md

Exit code 0 when the suite meets its gate (no failed case: for the attack corpus that
means no leak, no over-block and no wrong family; safe deviations are listed), 1
otherwise. ``warded eval semantic|governance`` (WP-6 CLI) calls the
same runners.
"""

from __future__ import annotations

import argparse
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

from warded.evals.governance import run_attack_corpus
from warded.evals.report import EvalReport
from warded.evals.semantic import run_semantic_cases


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m warded.evals", description=__doc__)
    parser.add_argument("suite", choices=["semantic", "governance"])
    parser.add_argument("--project", type=Path, default=Path("demo"), help="project directory")
    parser.add_argument("--cases", type=Path, default=Path("demo/expected/semantic_cases.yaml"))
    parser.add_argument("--corpus", type=Path, default=Path("evals/governance/attacks.yaml"))
    parser.add_argument("--report", type=Path, default=None, help="write the markdown report here")
    parser.add_argument("--json", type=Path, default=None, help="write the JSON report here")
    args = parser.parse_args(argv)

    from warded.service import Warded

    app = Warded.from_project(args.project)
    try:
        report: EvalReport
        if args.suite == "semantic":
            report = run_semantic_cases(app, args.cases)
            ok = report.failed == 0
        else:
            with tempfile.TemporaryDirectory(prefix="warded-eval-") as work:
                report = run_attack_corpus(app, args.corpus, work_dir=Path(work))
            ok = report.failed == 0
    finally:
        app.close()

    markdown = report.to_markdown()
    for path, text in ((args.report, markdown), (args.json, report.model_dump_json(indent=2))):
        if path is not None:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8")
    sys.stdout.write(markdown)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
