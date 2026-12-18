# BIRD mini-dev evaluation runner (optional)

An optional, standalone harness that scores a text-to-SQL predictor on the
[BIRD mini-dev](https://github.com/bird-bench/mini_dev) benchmark (SQLite dialect).
It is not part of the library and has no runtime dependencies (standard library only).

## What it measures

**Execution accuracy (EX)**, as BIRD defines it. For each question the runner
executes the predicted SQL and the gold SQL on the same SQLite database. The answer
is correct when the two result sets are equal: `set(predicted_rows) == set(gold_rows)`.
Row order and duplicate rows are ignored; values must match exactly.

- Scores are reported overall, by difficulty (`simple`, `moderate`, `challenging`) and by database.
- A query that errors, or runs past the per-query timeout (default 30 s, as in BIRD's
  evaluator), counts as wrong. Each item records its status: `correct`, `incorrect`,
  `pred_error`, `pred_timeout`, `predictor_error` or `gold_error`.
- Databases are opened read-only (`mode=ro`).

EX measures whether the agent returns the right rows. It does not measure SQL
efficiency (BIRD's VES/R-VES), safety or governance behaviour.

## Data: downloaded at run time, never vendored

`download` fetches the official archive into a cache directory:

| Item | Value |
|---|---|
| Archive | `https://bird-bench.oss-cn-beijing.aliyuncs.com/minidev.zip` (the "Download" link on the mini_dev GitHub page) |
| Size | 800,943,648 bytes (~801 MB zip; ~1.5 GB extracted SQLite DBs) |
| Checksum | size + MD5 `7beb6dab11e65f0fde563e644a1ea319`, pinned from the server's ETag (Aliyun OSS gives the MD5 for single-part uploads). The SHA-256 seen on the first download is recorded in `.complete.json`. |
| Extracted | only `minidev/MINIDEV/`: 11 SQLite DBs, `mini_dev_sqlite.json` (500 questions) and gold `.sql` files. The ~2 GB MySQL/PostgreSQL dumps are skipped. |
| Extra | the 2026 re-annotated questions from Hugging Face (`birdsql/bird_mini_dev`, pinned revision `5b256b5`, SHA-256 checked against the dataset manifest), ~0.5 MB |

Cache location: `$BIRD_CACHE_DIR` if set; otherwise `$XDG_CACHE_HOME/<project>/bird-minidev`,
where `$XDG_CACHE_HOME` defaults to `~/.cache`. `<project>` comes from `$BIRD_EVAL_PROJECT`
(default `warded`, so `~/.cache/warded/bird-minidev`). The download is idempotent: once `.complete.json` exists and every
listed file is present, `download` does nothing. Use `--force` to fetch again. Extraction
rejects path-traversal entries. The zip is deleted after extraction unless you pass
`--keep-archive`.

Question sets:

- `minidev-2024` (default): the 500 SQLite questions inside the archive, paired with its databases.
- `hf-2026`: BIRD's 2026 revision of the questions, evidence and gold SQL. It covers the same
  11 databases, and its difficulty mix is mostly `challenging`. BIRD validated this set against
  its own database images. This runner has not checked it against the archive's databases, so
  run the oracle self-test before relying on it.

## How to run

```bash
python bird_runner.py download                       # one time, ~801 MB

# Harness self-test: the oracle returns the gold SQL, so EX must be 100%.
ORACLE=1 python bird_runner.py run --predictor baseline_predictors:oracle_predict --limit 20

# Your predictor. Filters are optional.
python bird_runner.py run --predictor my_pkg.evals:predict \
    --limit 100 --db-filter superhero,formula_1 --difficulty challenging \
    --timeout 30 --out-dir reports
```

### Through warded: `--executor warded`

```bash
# From evals/bird, inside the warded project environment:
ORACLE=1 uv run python bird_runner.py run --predictor baseline_predictors:oracle_predict \
    --executor warded --limit 20
```

`warded_executor.py` writes a throwaway warded project per database (one SQLite source
named after the `db_id`, an `admin` role with a wildcard grant and an explicit
`allow_all` row rule, a local principal, federation and audit off) and runs the
predicted SQL through `Warded.query_sql` pinned to that source, so the guard, binding,
governance, planner, read-only execution and pagination all apply. The report then
also carries **guard compatibility**: for every question, whether the *gold* SQL is
accepted by warded and returns the same rows as direct execution (`compatible`,
`mismatch`, `refused` with warded's error code, `timeout`, `error`). With the oracle
predictor, EX through warded equals guard compatibility. Values are compared in
warded's JSON form (binary as `base64:...`). `--work-dir` keeps the generated projects.

Each run writes `reports/bird_report_<timestamp>.json` (config, summary and per-item results
with the predicted SQL, gold SQL, status and error) and a matching `.md` summary table.
Set the file name with `--name`. To use a custom question file, pass
`--questions-file path.json|.jsonl`.

### Plugging in a predictor

A predictor is any callable `(question, evidence, db_id, schema_text) -> sql`:

- `schema_text` holds the DB's `CREATE TABLE` statements.
- Pass it as `module:function` or `path/to/file.py:function`.
- `baseline_predictors.agent_adapter_predict` is the stub that shows where the project's agent plugs in.
- Real predictors must never read `bird_runner.current_example()`. It exists only so the oracle can reach the gold SQL.

If the predictor raises `NotImplementedError`, the run aborts. Any other exception is recorded
against that item as `predictor_error`, and the run continues.

The runner is also importable:

```python
import bird_runner

report = bird_runner.evaluate(bird_runner.default_cache_dir(), my_predict, limit=50)
bird_runner.write_report(report, "reports")
```

## Tests

The tests live with the project's tests (from the repository root):

```bash
uv run pytest -q tests/evals/bird
```

They build a tiny fake dataset (a few questions and a temporary SQLite DB) and a local zip
served over `file://`, so they need no network. They cover:

- EX set semantics, statuses, timeouts, read-only access, filters and the CLI
- download verification, idempotency and path-traversal rejection
- the warded executor against a fake `Warded`: generated projects pass the config
  loader, cursor paging, error mapping and the guard-compatibility summary

## License and attribution

BIRD mini-dev is created by the BIRD team and licensed
[CC BY-SA 4.0](https://creativecommons.org/licenses/by-sa/4.0/). This repository does not
redistribute it: the data is downloaded to your local cache at run time. Generated reports
contain BIRD questions and SQL. If you share or publish them, attribute BIRD and keep them
under CC BY-SA 4.0. This runner's own code is licensed separately, under the project's license.

If you report BIRD results, cite:

```bibtex
@article{li2024can,
  title={Can llm already serve as a database interface? a big bench for large-scale database grounded text-to-sqls},
  author={Li, Jinyang and Hui, Binyuan and Qu, Ge and Yang, Jiaxi and Li, Binhua and Li, Bowen and Wang, Bailin and Qin, Bowen and Geng, Ruiying and Huo, Nan and others},
  journal={Advances in Neural Information Processing Systems},
  volume={36},
  year={2024}
}
```
