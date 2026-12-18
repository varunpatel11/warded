"""WP-6: identity resolvers and audit sinks."""

from __future__ import annotations

import dataclasses
import hashlib
import json
import os
import stat
import threading
from pathlib import Path

import pytest
import sqlglot

from warded.audit.events import AuditEvent
from warded.audit.sinks import (
    JsonlSink,
    NullSink,
    StdoutSink,
    build_sink,
    redact_literals,
    sql_fingerprint,
)
from warded.config import LoadedConfig
from warded.config.models import AuditConfig, IdentityConfig, StaticToken, TrustedHeaderConfig
from warded.context import Credentials
from warded.errors import ErrorCode, WardedError
from warded.identity import build_resolver
from warded.interfaces import IdentityResolver
from warded.types import AuthMethod, Surface


def sha(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def resolver_for(
    config: LoadedConfig, identity: IdentityConfig, environ: dict[str, str] | None = None
) -> IdentityResolver:
    project = config.project.model_copy(update={"identity": identity})
    return build_resolver(dataclasses.replace(config, project=project), environ=environ or {})


def creds(**kwargs: object) -> Credentials:
    return Credentials(surface=Surface.REST, **kwargs)  # type: ignore[arg-type]


def unauthenticated(resolver: IdentityResolver, credentials: Credentials) -> WardedError:
    with pytest.raises(WardedError) as exc:
        resolver.resolve(credentials)
    assert exc.value.code is ErrorCode.UNAUTHENTICATED
    return exc.value


def test_static_tokens_by_hash_and_env(demo_config: LoadedConfig) -> None:
    identity = IdentityConfig(
        tokens=[
            StaticToken(subject="mo", token_sha256=sha("tok-mo")),
            StaticToken(subject="ada", token_env="ADA_TOKEN"),
            StaticToken(subject="gus", token_env="UNSET_TOKEN"),
        ]
    )
    resolver = resolver_for(demo_config, identity, {"ADA_TOKEN": "tok-ada"})
    mo = resolver.resolve(creds(bearer_token="tok-mo"))
    assert (mo.subject, mo.roles, mo.auth_method) == ("mo", ("marketing",), AuthMethod.STATIC_TOKEN)
    assert dict(mo.attributes) == {"region": "EMEA"} and mo.display_name
    assert resolver.resolve(creds(bearer_token="tok-ada")).roles == ("admin", "analyst")
    err = unauthenticated(resolver, creds(bearer_token="tok-nope"))
    assert "tok-nope" not in err.message
    unauthenticated(resolver, creds(bearer_token=""))
    unauthenticated(resolver, creds())


def test_an_invalid_token_never_falls_back_to_local(demo_config: LoadedConfig) -> None:
    resolver = resolver_for(demo_config, IdentityConfig(allow_local=True))
    assert resolver.resolve(creds(local_subject="ana")).auth_method is AuthMethod.LOCAL
    unauthenticated(resolver, creds(bearer_token="bad", local_subject="ana"))


def test_local_identity_is_opt_in(demo_config: LoadedConfig) -> None:
    resolver = resolver_for(demo_config, IdentityConfig(allow_local=False))
    unauthenticated(resolver, creds(local_subject="ana"))
    open_resolver = resolver_for(demo_config, IdentityConfig(allow_local=True))
    unauthenticated(open_resolver, creds(local_subject="  "))
    stranger = open_resolver.resolve(creds(local_subject="stranger"))
    assert stranger.roles == ()


def test_trusted_header_needs_the_shared_secret(demo_config: LoadedConfig) -> None:
    identity = IdentityConfig(
        trusted_header=TrustedHeaderConfig(enabled=True, shared_secret_env="PROXY_SECRET")
    )
    resolver = resolver_for(demo_config, identity, {"PROXY_SECRET": "s3cret"})
    ok = resolver.resolve(
        creds(headers={"x-warded-proxy-secret": "s3cret", "x-forwarded-user": "ana"})
    )
    assert ok.subject == "ana" and ok.auth_method is AuthMethod.TRUSTED_HEADER
    unauthenticated(
        resolver, creds(headers={"X-Warded-Proxy-Secret": "wrong", "X-Forwarded-User": "ana"})
    )
    unauthenticated(resolver, creds(headers={"X-Warded-Proxy-Secret": "s3cret"}))
    # a spoofed user header without the secret is not even recognised as proxy identity
    unauthenticated(resolver, creds(headers={"X-Forwarded-User": "ada"}))
    no_secret = resolver_for(demo_config, identity, {})
    unauthenticated(
        no_secret, creds(headers={"X-Warded-Proxy-Secret": "", "X-Forwarded-User": "ana"})
    )


def event(**kwargs: object) -> AuditEvent:
    base: dict[str, object] = {
        "event_id": "e1",
        "query_id": "q1",
        "surface": Surface.CLI,
        "tool": "whoami",
        "outcome": "ok",
    }
    base.update(kwargs)
    return AuditEvent.model_validate(base)


def test_jsonl_sink_appends_private_lines(tmp_path: Path) -> None:
    path = tmp_path / "nested" / "audit.jsonl"
    sink = JsonlSink(path)
    threads = [
        threading.Thread(target=sink.emit, args=(event(query_id=f"q{i}"),)) for i in range(20)
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    sink.close()
    sink.close()
    lines = path.read_text(encoding="utf-8").splitlines()
    assert sorted(json.loads(line)["query_id"] for line in lines) == sorted(
        f"q{i}" for i in range(20)
    )
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
    with pytest.raises(RuntimeError):
        sink.emit(event())
    again = JsonlSink(path)
    again.emit(event(query_id="after"))
    again.close()
    assert path.read_text(encoding="utf-8").count("\n") == 21


def test_stdout_sink_and_builder(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    StdoutSink().emit(event(query_id="to-stdout"))
    assert json.loads(capsys.readouterr().out)["query_id"] == "to-stdout"
    jsonl = build_sink(AuditConfig(path="logs/a.jsonl"), project_dir=tmp_path)
    assert isinstance(jsonl, JsonlSink) and jsonl.path == tmp_path / "logs" / "a.jsonl"
    jsonl.close()
    assert isinstance(build_sink(AuditConfig(sink="stdout"), project_dir=tmp_path), StdoutSink)
    assert isinstance(build_sink(AuditConfig(sink="none"), project_dir=tmp_path), NullSink)


def test_literals_are_redacted_and_fingerprints_group_by_shape() -> None:
    a = sqlglot.parse_one(
        "SELECT name FROM customers WHERE email = 'a@example.com' AND id IN (1, 2) AND x > -3.5 LIMIT 10"
    )
    b = sqlglot.parse_one(
        "select name from customers where email='z@example.org' and id in (7, 8) and x > -1 limit 99"
    )
    redacted = redact_literals(a, dialect="sqlite")
    assert "a@example.com" not in redacted and "3.5" not in redacted
    assert (
        redacted == "SELECT name FROM customers WHERE email = ? AND id IN (?, ?) AND x > -? LIMIT ?"
    )
    assert redact_literals(a, dialect="postgres") == redacted  # '?' in every dialect
    assert sql_fingerprint(a, dialect="sqlite") == sql_fingerprint(b, dialect="sqlite")
    assert sql_fingerprint(a, dialect="sqlite").startswith("sha256:")
    assert a.sql() != redacted  # the input AST is not modified
    assert redact_literals(sqlglot.parse_one("'x'"), dialect="duckdb") == "?"
