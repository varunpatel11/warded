"""Regressions for the fifth security review, through the real service on the demo
project. The decisions behind each fix are in docs/DECISIONS.md section 8.

F-a. A runtime directory left by a sandbox killed together with its zygote is removed
     by the next sandbox to start; one whose owner is alive never is.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from support.web import project_copy
from warded.sandbox import OWNER_LOCK, _Zygote, sweep_runtimes


# =========================================================================== F-a


def _runtime(root: Path, name: str, *, lock: bool = True) -> Path:
    """A runtime directory as a killed sandbox leaves it: spill files and an owner lock
    nobody holds."""
    path = root / name
    spill = path / "worker-1" / "source-marketing"
    spill.mkdir(parents=True)
    (spill / "duckdb_temp_storage-0.tmp").write_bytes(b"x" * 4096)
    if lock:
        (path / OWNER_LOCK).write_text("pid 1 start_time 1\n")
    return path


def test_fa_the_sweep_removes_only_abandoned_runtime_directories(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    abandoned = _runtime(tmp_path, "warded-abandoned")
    held = _runtime(tmp_path, "warded-held")
    unmarked = _runtime(tmp_path, "warded-eval-x", lock=False)  # another warded-* directory
    other = _runtime(tmp_path, "elsewhere")  # not named warded-*
    (tmp_path / "warded-link").symlink_to(other, target_is_directory=True)
    (tmp_path / "warded-file").write_text("x")
    linked = _runtime(tmp_path, "warded-linked-lock", lock=False)
    (linked / OWNER_LOCK).symlink_to(other / OWNER_LOCK)
    holder = os.open(held / OWNER_LOCK, os.O_RDWR)  # its owner is alive
    try:
        fcntl.flock(holder, fcntl.LOCK_EX)
        assert sweep_runtimes(tmp_path) == [abandoned]
    finally:
        os.close(holder)
    assert not abandoned.exists()
    assert all(p.exists() for p in (held, unmarked, other, linked, tmp_path / "warded-file"))
    assert sweep_runtimes(tmp_path) == [held]  # once its owner is gone
    uid = os.getuid()
    monkeypatch.setattr(os, "getuid", lambda: uid + 1)  # another user's directories
    foreign = _runtime(tmp_path, "warded-foreign")
    assert sweep_runtimes(tmp_path) == [] and foreign.exists()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="the sandbox needs fork")
def test_fa_this_sandboxs_runtime_directory_holds_its_owner_lock() -> None:
    runtime = _Zygote._runtime  # this session's (tests/conftest.py keeps it open)
    assert runtime is not None
    lock = runtime / OWNER_LOCK
    assert lock.stat().st_mode & 0o777 == 0o600
    assert lock.read_text().startswith(f"pid {os.getpid()} start_time ")
    probe = os.open(lock, os.O_RDWR)
    try:
        with pytest.raises(BlockingIOError):
            fcntl.flock(probe, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(probe)
    assert runtime not in sweep_runtimes(runtime.parent) and runtime.exists()


_KILLED_TOGETHER = """
import json, sys, time
from warded.context import Credentials
from warded.contracts import QuerySqlRequest
from warded.sandbox import _Zygote
from warded.service import Warded
from warded.types import Surface

app = Warded.from_project(sys.argv[1], environ={})
app.query_sql(Credentials(Surface.PYTHON, local_subject="ada"), QuerySqlRequest(sql="SELECT 1"))
(worker,) = app._components.sandbox._idle
spill = worker.spill / "source-marketing"
spill.mkdir()
(spill / "duckdb_temp_storage-0.tmp").write_bytes(b"x" * 4096)  # as DuckDB leaves it
print(json.dumps({
    "runtime": str(_Zygote._runtime), "zygote": _Zygote._shared.process.pid,
    "worker": worker.pid,
}), flush=True)
time.sleep(120)
"""

_NEXT = """
import json, sys
from pathlib import Path
from warded.service import Warded

app = Warded.from_project(sys.argv[1], environ={})
print(json.dumps({"left": Path(sys.argv[2]).exists()}), flush=True)
app.close()
"""


@pytest.mark.skipif(not Path("/proc/self").exists(), reason="needs /proc")
def test_fa_a_sandbox_killed_with_its_zygote_is_swept_by_the_next_one(
    tmp_path: Path, demo_data: Path
) -> None:
    project = project_copy(tmp_path)
    config = str(project / "warded.yaml")
    server = subprocess.Popen(
        [sys.executable, "-c", _KILLED_TOGETHER, config],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        text=True,
        cwd=project,
    )
    try:
        assert server.stdout is not None
        facts = json.loads(server.stdout.readline())
        # All at once, the zygote first so that nothing is left to clean up: a container
        # stop or a cgroup out-of-memory kill.
        for pid in (facts["zygote"], facts["worker"], server.pid):
            with contextlib.suppress(ProcessLookupError):
                os.kill(pid, signal.SIGKILL)
    finally:
        server.kill()
        server.wait(30)
    runtime = Path(facts["runtime"])
    assert (runtime / OWNER_LOCK).exists()
    assert list(runtime.rglob("duckdb_temp_storage-0.tmp"))  # left behind
    ours = _Zygote._runtime  # this session's: its owner (this process) is alive
    done = subprocess.run(
        [sys.executable, "-c", _NEXT, config, str(runtime)],
        capture_output=True,
        text=True,
        timeout=120,
        check=True,
        cwd=project,
    )
    assert json.loads(done.stdout.strip().splitlines()[-1]) == {"left": False}
    assert not runtime.exists()
    assert ours is None or ours.exists()
