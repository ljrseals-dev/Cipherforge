"""Unit tests for the restore-point engine.

Uses temp dirs and a fake LLM. No live sandbox or real Ollama required.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import restore as rst  # noqa: E402


@pytest.fixture
def project(tmp_path):
    """Minimal CipherForge-like tree."""
    (tmp_path / "config.toml").write_text('[llm]\nmodel = "llama3.2"\n')
    (tmp_path / "logs").mkdir()
    (tmp_path / "logs" / "audit.jsonl").write_text('{"event":"start"}\n')
    (tmp_path / ".guardrag_storage").mkdir()
    (tmp_path / ".guardrag_storage" / "index.faiss").write_bytes(b"FAKEINDEX")
    return tmp_path


def test_create_and_list(project):
    store = rst.RestoreStore(project / "store", project)
    m = store.create("baseline", type_="manual", run_tests=False)
    assert m.id
    assert m.type == "manual"
    assert m.description == "baseline"
    assert len(m.files) >= 2  # config + audit at least
    points = store.list_points()
    assert len(points) == 1
    assert points[0].id == m.id


def test_round_trip_restore(project):
    store = rst.RestoreStore(project / "store", project)
    m1 = store.create("before change", type_="manual", run_tests=False)

    # mutate
    (project / "config.toml").write_text('[llm]\nmodel = "changed"\n')
    (project / "logs" / "audit.jsonl").write_text('{"event":"changed"}\n')

    changes = store.diff(m1.id)
    assert any(c["status"] == "modified" for c in changes)

    # apply restores original content; also creates a pre-snapshot
    pre = store.apply(m1.id, create_pre_snapshot=True)
    assert (project / "config.toml").read_text() == '[llm]\nmodel = "llama3.2"\n'
    assert (project / "logs" / "audit.jsonl").read_text() == '{"event":"start"}\n'
    assert pre is not None
    assert pre.label == "pre-restore"

    # list now has original + pre
    assert len(store.list_points()) >= 2


def test_suggest_valid_id(project):
    store = rst.RestoreStore(project / "store", project)
    m = store.create("tests passing", type_="manual", run_tests=False)

    def fake_llm(prompt: str) -> str:
        assert m.id in prompt
        return m.id  # exact id

    chosen = store.suggest("something broke after cache refresh", fake_llm)
    assert chosen == m.id


def test_suggest_rejects_invalid_id(project):
    store = rst.RestoreStore(project / "store", project)
    store.create("good point", type_="manual", run_tests=False)

    def bad_llm(prompt: str) -> str:
        return "not-a-real-id-at-all"

    chosen = store.suggest("broken", bad_llm)
    assert chosen is None


def test_suggest_prefix_match(project):
    store = rst.RestoreStore(project / "store", project)
    m = store.create("tests passing", type_="manual", run_tests=False)
    prefix = m.id[:6]

    def llm(prompt: str) -> str:
        return prefix

    chosen = store.suggest("problem", llm)
    assert chosen == m.id


def test_apply_unknown_id_raises(project):
    store = rst.RestoreStore(project / "store", project)
    with pytest.raises(FileNotFoundError):
        store.apply("deadbeefdead")


def test_os_adapter_refuses_without_root_or_unsupported(project):
    adapter = rst.OsSnapshotAdapter(enabled=True)
    # In this environment we are not root and FS is not btrfs/zfs;
    # either PolicyViolation is acceptable.
    with pytest.raises(rst.PolicyViolation):
        adapter.create("test")


def test_manifest_roundtrip_json(project):
    store = rst.RestoreStore(project / "store", project)
    m = store.create("json check", type_="auto", run_tests=False)
    loaded = store.get(m.id)
    assert loaded is not None
    assert loaded.id == m.id
    assert loaded.type == "auto"
    assert loaded.description == "json check"
