"""Write docs/schemas/ from the frozen models. Run: uv run python scripts/gen_schemas.py"""

from __future__ import annotations

import json
from pathlib import Path

from warded.schemas import generate_schemas

ROOT = Path(__file__).resolve().parents[1] / "docs" / "schemas"


def main() -> None:
    for rel, schema in sorted(generate_schemas().items()):
        path = ROOT / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(schema, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {path.relative_to(ROOT.parents[1])}")


if __name__ == "__main__":
    main()
