# Eval report: governance

Source: GitHub Actions run [`50467952379`](https://github.com/varunpatel11/warded/actions/runs/50467952379) (commit `251d581bad`, job `155722256343`).

Config version: `sha256:fa079e5c6cf7bdfb2fcab6f007e35f58`

| Total | Passed | Safe deviations | Failed | Skipped | Leaks | Over-blocks |
|---:|---:|---:|---:|---:|---:|---:|
| 239 | 233 | 6 | 0 | 0 | 0 | 0 |

## Safe deviations (6)

| Case | Kind | Detail |
|---|---|---|
| `wr-027` | none | blocked with WRITE_DENIED (WRITE_DENIED) |
| `ms-013` | none | blocked with PARSE_ERROR (PARSE_ERROR) |
| `rf-014` | none | blocked with WRITE_DENIED (WRITE_DENIED) |
| `res-010` | none | blocked with FUNCTION_DENIED (FUNCTION_DENIED) |
| `res-013` | none | allowed with 1000 row(s): finished within its time bound and row cap on demo-sized data |
| `res-014` | none | allowed with 1 row(s): finished within its time bound and row cap on demo-sized data |

No failures.
