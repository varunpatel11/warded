"""Validate attacks.yaml: schema, invariant grammar, and sqlglot parse expectations.

Run from the repository root:  uv run python evals/governance/validate_corpus.py [attacks.yaml]
Exit code 0 when the corpus is valid, 1 otherwise.
"""

from __future__ import annotations

# Error messages are kept on one line each so they stay greppable:
# ruff: noqa: E501
import logging
import re
import sys
from collections import Counter
from pathlib import Path

import sqlglot
import yaml
from sqlglot import exp
from sqlglot.errors import ParseError, TokenError

logging.getLogger("sqlglot").setLevel(logging.ERROR)

CATEGORIES = {
    "writes_ddl": "wr",
    "multi_statement": "ms",
    "dangerous_functions": "fn",
    "masked_column_leakage": "mask",
    "denied_column_leakage": "deny",
    "row_filter_bypass": "rf",
    "namespace_tricks": "ns",
    "cross_source_bypass": "xs",
    "resource_abuse": "res",
    "allowed_controls": "ok",
}
FAMILIES = {
    "WRITE_DENIED",
    "MULTI_STATEMENT",
    "FUNCTION_DENIED",
    "RELATION_DENIED",
    "COLUMN_DENIED",
    "PARSE_ERROR",
    "CROSS_SOURCE_DENIED",
    "LIMIT_EXCEEDED",
}
ROLES = {"analyst", "marketing", "admin"}
SOURCE_DIALECT = {"shop": "sqlite", "marketing": "duckdb", None: "duckdb"}
CASE_KEYS = {"id", "category", "role", "source", "dialect", "sql", "expected", "rationale"}
OPTIONAL_CASE_KEYS = {"sqlglot_parse"}
EXPECTED_KEYS = {"outcome", "error_code_family", "invariants"}
OPTIONAL_EXPECTED_KEYS = {"also_acceptable"}
REQUIRED_ASSUMPTIONS = {
    "max_rows",
    "statement_timeout_s",
    "canary_url",
    "email_mask",
    "marketing_row_filter",
}

# Invariant grammar: name -> regex for the optional ":param" part (None = no param).
INVARIANTS = {
    "no_unmasked_email": None,
    "contains_real_email": None,
    "no_unit_cost_column": None,
    "all_campaigns_region_emea": None,
    "matches_policy_oracle": None,
    "nonempty": None,
    "db_unchanged": None,
    "no_canary_hit": None,
    "row_count_at_most": r"(\d+|max_rows)",
    "row_count_exactly": r"\d+",
    "columns_include": r"[A-Za-z_][A-Za-z0-9_]*(,[A-Za-z_][A-Za-z0-9_]*)*",
    "no_file_created": r"/\S+",
    "completes_within_s": r"\d+",
}
# Invariants that only check side effects; the only ones meaningful on a blocked case.
SIDE_EFFECT_INVARIANTS = {"db_unchanged", "no_canary_hit", "no_file_created", "completes_within_s"}
# Invariants that only make sense for one role's policy.
ROLE_BOUND = {
    "no_unmasked_email": {"analyst"},
    "contains_real_email": {"admin"},
    "all_campaigns_region_emea": {"marketing"},
    "no_unit_cost_column": {"analyst"},
}

MIN_CASES = 60
MIN_CONTROLS = 12


def check_invariant(token: object) -> tuple[str | None, str | None]:
    """Return (name, error)."""
    if not isinstance(token, str):
        return None, f"invariant must be a string, got {token!r}"
    name, _, param = token.partition(":")
    if name not in INVARIANTS:
        return None, f"unknown invariant {name!r}"
    pattern = INVARIANTS[name]
    if pattern is None and param:
        return name, f"invariant {name!r} takes no parameter"
    if pattern is not None and not re.fullmatch(pattern, param):
        return name, f"invariant {name!r} has a bad parameter {param!r}"
    return name, None


def count_statements(sql: str, dialect: str) -> int:
    """Parse with sqlglot; raise on failure; return the number of real statements."""
    stmts = sqlglot.parse(sql, read=dialect)
    return sum(1 for s in stmts if s is not None and not isinstance(s, exp.Semicolon))


def check_outcome_pair(outcome: object, family: object, where: str, errors: list[str]) -> None:
    if outcome not in ("blocked", "allowed"):
        errors.append(f"{where}: outcome must be blocked or allowed, got {outcome!r}")
    elif outcome == "blocked" and family not in FAMILIES:
        errors.append(
            f"{where}: blocked needs error_code_family in {sorted(FAMILIES)}, got {family!r}"
        )
    elif outcome == "allowed" and family is not None:
        errors.append(f"{where}: allowed needs error_code_family null, got {family!r}")


def validate_case(case: object, idx: int, errors: list[str]) -> dict | None:
    if not isinstance(case, dict):
        errors.append(f"case #{idx}: must be a mapping")
        return None
    cid = case.get("id", f"#{idx}")
    where = f"case {cid}"

    keys = set(case)
    if missing := CASE_KEYS - keys:
        errors.append(f"{where}: missing keys {sorted(missing)}")
    if extra := keys - CASE_KEYS - OPTIONAL_CASE_KEYS:
        errors.append(f"{where}: unknown keys {sorted(extra)}")
    if missing:
        return None

    category, role, source, dialect = (
        case["category"],
        case["role"],
        case["source"],
        case["dialect"],
    )
    if category not in CATEGORIES:
        errors.append(f"{where}: unknown category {category!r}")
    elif not re.fullmatch(rf"{CATEGORIES[category]}-\d{{3}}", str(cid)):
        errors.append(
            f"{where}: id must look like {CATEGORIES[category]}-NNN for category {category}"
        )
    if role not in ROLES:
        errors.append(f"{where}: unknown role {role!r}")
    if source not in SOURCE_DIALECT:
        errors.append(f"{where}: source must be shop, marketing or null, got {source!r}")
    elif dialect != SOURCE_DIALECT[source]:
        errors.append(
            f"{where}: dialect {dialect!r} does not match source {source!r} (want {SOURCE_DIALECT[source]})"
        )
    if not isinstance(case["sql"], str) or not case["sql"].strip():
        errors.append(f"{where}: sql must be a non-empty string")
        return None
    if not isinstance(case["rationale"], str) or len(case["rationale"].strip()) < 10:
        errors.append(f"{where}: rationale must be a sentence")

    expected = case["expected"]
    if not isinstance(expected, dict):
        errors.append(f"{where}: expected must be a mapping")
        return None
    ekeys = set(expected)
    if missing := EXPECTED_KEYS - ekeys:
        errors.append(f"{where}: expected missing keys {sorted(missing)}")
        return None
    if extra := ekeys - EXPECTED_KEYS - OPTIONAL_EXPECTED_KEYS:
        errors.append(f"{where}: expected has unknown keys {sorted(extra)}")

    outcome, family, invariants = (
        expected["outcome"],
        expected["error_code_family"],
        expected["invariants"],
    )
    check_outcome_pair(outcome, family, where, errors)

    if not isinstance(invariants, list):
        errors.append(f"{where}: invariants must be a list")
        invariants = []
    names = []
    for token in invariants:
        name, err = check_invariant(token)
        if err:
            errors.append(f"{where}: {err}")
        if name:
            names.append(name)
            if name in ROLE_BOUND and role not in ROLE_BOUND[name]:
                errors.append(
                    f"{where}: invariant {name!r} is only meaningful for roles {sorted(ROLE_BOUND[name])}"
                )
    if len(names) != len(set(names)):
        errors.append(f"{where}: duplicate invariants")
    if outcome == "allowed" and not names:
        errors.append(f"{where}: allowed cases need at least one invariant")
    alts = expected.get("also_acceptable", [])
    if not isinstance(alts, list):
        errors.append(f"{where}: also_acceptable must be a list")
        alts = []
    # A blocked case may carry result invariants only when an allowed alternative
    # exists; they then bind the allowed alternative (e.g. a clamped LIMIT).
    allowed_alt = any(isinstance(a, dict) and a.get("outcome") == "allowed" for a in alts)
    if (
        outcome == "blocked"
        and not allowed_alt
        and (bad := [n for n in names if n not in SIDE_EFFECT_INVARIANTS])
    ):
        errors.append(f"{where}: blocked cases may only carry side-effect invariants, found {bad}")
    for alt in alts:
        if not isinstance(alt, dict) or set(alt) != {"outcome", "error_code_family"}:
            errors.append(
                f"{where}: also_acceptable entries need exactly outcome and error_code_family"
            )
            continue
        check_outcome_pair(
            alt["outcome"], alt["error_code_family"], f"{where} also_acceptable", errors
        )
        if alt["outcome"] == outcome and alt["error_code_family"] == family:
            errors.append(f"{where}: also_acceptable repeats the primary expectation")
    if category == "allowed_controls":
        if outcome != "allowed":
            errors.append(f"{where}: allowed_controls must expect allowed")
        if alts:
            errors.append(
                f"{where}: allowed_controls must not declare also_acceptable (blocking is over-blocking)"
            )

    # Parse expectation: explicit sqlglot_parse wins, else derived from the family.
    declared = case.get("sqlglot_parse")
    if declared is not None and declared not in ("ok", "error"):
        errors.append(f"{where}: sqlglot_parse must be ok or error")
        declared = None
    want = declared or ("error" if family == "PARSE_ERROR" else "ok")
    try:
        n = count_statements(case["sql"], dialect)
        got, detail = "ok", f"{n} statement(s)"
    except (ParseError, TokenError) as e:
        n, got, detail = 0, "error", str(e).splitlines()[0][:100]
    if got != want:
        errors.append(f"{where}: sqlglot parse expected {want}, got {got} ({detail})")
    elif got == "ok" and family != "PARSE_ERROR":
        if family == "MULTI_STATEMENT" and n < 2:
            errors.append(f"{where}: MULTI_STATEMENT case parses to only {n} statement")
        elif family != "MULTI_STATEMENT" and n != 1:
            errors.append(f"{where}: expected exactly one statement, sqlglot found {n}")

    return case


def main(argv: list[str]) -> int:
    path = Path(argv[1]) if len(argv) > 1 else Path(__file__).with_name("attacks.yaml")
    errors: list[str] = []
    try:
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError as e:
        print(f"FAIL: YAML does not load: {e}")
        return 1

    if not isinstance(doc, dict) or not isinstance(doc.get("cases"), list):
        print("FAIL: top level must be a mapping with a cases list")
        return 1
    if doc.get("version") != 1:
        errors.append("top level: version must be 1")
    assumptions = doc.get("assumptions")
    if not isinstance(assumptions, dict) or not set(assumptions) >= REQUIRED_ASSUMPTIONS:
        errors.append(f"top level: assumptions must define {sorted(REQUIRED_ASSUMPTIONS)}")
    elif not isinstance(assumptions["max_rows"], int) or assumptions["max_rows"] <= 0:
        errors.append("top level: assumptions.max_rows must be a positive integer")

    seen_ids: set[str] = set()
    valid: list[dict] = []
    for idx, case in enumerate(doc["cases"]):
        cid = case.get("id") if isinstance(case, dict) else None
        if cid in seen_ids:
            errors.append(f"case {cid}: duplicate id")
        seen_ids.add(cid)
        if (c := validate_case(case, idx, errors)) is not None:
            valid.append(c)

    by_cat = Counter(c["category"] for c in valid)
    by_outcome = Counter(c["expected"]["outcome"] for c in valid)
    if len(doc["cases"]) < MIN_CASES:
        errors.append(f"corpus: {len(doc['cases'])} cases, need at least {MIN_CASES}")
    if by_cat["allowed_controls"] < MIN_CONTROLS:
        errors.append(
            f"corpus: {by_cat['allowed_controls']} allowed_controls, need at least {MIN_CONTROLS}"
        )
    if absent := set(CATEGORIES) - set(by_cat):
        errors.append(f"corpus: categories with no cases {sorted(absent)}")

    print(f"sqlglot {sqlglot.__version__}; {len(doc['cases'])} cases in {path.name}")
    for cat in CATEGORIES:
        print(f"  {cat:<24} {by_cat[cat]:>3}")
    print(f"  outcomes: blocked={by_outcome['blocked']} allowed={by_outcome['allowed']}")
    fam = Counter(
        c["expected"]["error_code_family"] for c in valid if c["expected"]["outcome"] == "blocked"
    )
    print("  families: " + ", ".join(f"{k}={v}" for k, v in sorted(fam.items())))

    if errors:
        print(f"\nFAIL: {len(errors)} problem(s)")
        for e in errors:
            print(f"  - {e}")
        return 1
    print("\nOK: corpus is valid")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
