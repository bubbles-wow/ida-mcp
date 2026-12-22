from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from ida_nexus import RemoteError
from zeromcp import McpToolError

from ida_mcp import mcp as mcp_api


@pytest.fixture(autouse=True)
def _silence_trace(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        mcp_api,
        "TRACE",
        SimpleNamespace(path=Path("unused"), emit=lambda *_args, **_kwargs: None),
    )


class _FakeHandle:
    def __init__(self, error: Exception | None = None) -> None:
        self.calls: list[tuple[str, bool]] = []
        self.error = error

    def shutdown_database(self, *, save: bool = True) -> dict[str, object]:
        self.calls.append(("shutdown_database", save))
        if self.error is not None:
            raise self.error
        return {"shutting_down": True, "save": save}


class _FakeSession:
    def __init__(self, error: Exception | None = None) -> None:
        self.handle = _FakeHandle(error)


class _FakeManager:
    def __init__(self, error: Exception | None = None) -> None:
        self.session = _FakeSession(error)
        self.close_calls: list[str | None] = []

    def _get_session(self, instance_id: str | None):
        return instance_id or "current", self.session

    def close_database(self, instance_id: str | None):
        self.close_calls.append(instance_id)
        return {"closed": True, "final_lease": True, "idb_path": "x.i64"}


def test_close_database_readonly_discards_unsaved_changes(monkeypatch) -> None:
    manager = _FakeManager()
    monkeypatch.setattr(mcp_api, "DATABASE_MANAGER", manager)

    result = mcp_api.close_database("db1", save=False)

    assert result["closed"] is True
    assert manager.session.handle.calls == [("shutdown_database", False)]
    assert manager.close_calls == ["db1"]


def test_close_database_readonly_releases_shared_lease(monkeypatch) -> None:
    manager = _FakeManager(RemoteError("instance_shared", "shared", 409))
    monkeypatch.setattr(mcp_api, "DATABASE_MANAGER", manager)

    result = mcp_api.close_database("db1", save=False)

    assert result["final_lease"] is True
    assert manager.session.handle.calls == [("shutdown_database", False)]
    assert manager.close_calls == ["db1"]


def test_close_database_readonly_does_not_fall_back_on_busy(monkeypatch) -> None:
    manager = _FakeManager(RemoteError("instance_busy", "busy", 409))
    monkeypatch.setattr(mcp_api, "DATABASE_MANAGER", manager)

    with pytest.raises(McpToolError):
        mcp_api.close_database("db1", save=False)

    assert manager.close_calls == []


def test_close_database_default_keeps_saving(monkeypatch) -> None:
    manager = _FakeManager()
    monkeypatch.setattr(mcp_api, "DATABASE_MANAGER", manager)

    mcp_api.close_database("db1")

    assert manager.session.handle.calls == []
    assert manager.close_calls == ["db1"]


def test_run_structured_does_not_wait_for_autoanalysis(monkeypatch) -> None:
    calls: dict[str, object] = {}

    class FakeManager:
        def resolve_instance_id(self, instance_id: str | None) -> str:
            calls["resolved"] = instance_id
            return "db1"

        def execute_python(self, code: str, instance_id: str | None, **kwargs):
            calls.update(kwargs)
            calls["code"] = code
            calls["instance_id"] = instance_id
            return {"result": None, "stdout": "", "stderr": ""}

    monkeypatch.setattr(mcp_api, "DATABASE_MANAGER", FakeManager())

    mcp_api._run_structured("result", "db1")

    assert calls["resolved"] == "db1"
    assert calls["instance_id"] == "db1"
    assert str(calls["code"]).startswith(mcp_api._STRUCTURED_PREAMBLE)
    assert "ensure_autoanalysis" not in calls


def test_new_structured_tools_embed_arguments(monkeypatch) -> None:
    codes: list[str] = []

    class FakeManager:
        def resolve_instance_id(self, instance_id: str | None) -> str:
            return instance_id or "db1"

        def execute_python(self, code: str, instance_id: str | None, **kwargs):
            codes.append(code)
            return {"result": None, "stdout": "", "stderr": ""}

    monkeypatch.setattr(mcp_api, "DATABASE_MANAGER", FakeManager())

    mcp_api.analyze_range("0x1000", "0x1100")
    mcp_api.strings("needle", limit=9999)
    mcp_api.exports("foo", limit=0)
    mcp_api.symbols("sym")
    mcp_api.xrefs_from("0x1000", limit=2)
    mcp_api.callers("0x1000", limit=2)
    mcp_api.structs("Func")
    mcp_api.types("DWORD")

    assert len(codes) == 8
    assert "plan_and_wait(start, end)" in codes[0]
    assert "'0x1000'" in codes[0] and "'0x1100'" in codes[0]
    assert "get_strlist_item_ex" in codes[1] and "len(out) >= 500" in codes[1]
    assert "get_entry_qty" in codes[2] and "len(out) >= 1" in codes[2]
    assert "get_nlist_size" in codes[3]
    assert "first_from" in codes[4] and "len(out) >= 2" in codes[4]
    assert "first_to" in codes[5] and "get_func" in codes[5]
    assert "get_udt_details" in codes[6] and "print_tinfo" in codes[6]
    assert "named_types" in codes[7] and "print_tinfo" in codes[7]


def _write_fake_crashed_database(base: Path) -> Path:
    i64 = base / "fake.i64"
    i64.write_bytes(b"packed-placeholder")
    header = bytearray(28)
    header[18] = 1
    header[19:28] = b"B-tree v2"
    (base / "fake.id0").write_bytes(bytes(header))
    for suffix in (".id1", ".id2", ".nam", ".til"):
        (base / f"fake{suffix}").write_bytes(b"component")
    return i64


def test_clear_stale_lock_moves_components_to_backup(tmp_path: Path) -> None:
    i64 = _write_fake_crashed_database(tmp_path)

    assert mcp_api.inspect_database_lock(str(i64))["state"]["state"] == "crashed"
    result = mcp_api.clear_stale_lock(str(i64))

    backup = Path(result["backup_dir"])
    assert backup.is_dir()
    assert len(result["moved"]) == 5
    assert len(list(backup.iterdir())) == 5
    assert i64.exists()
    assert not (tmp_path / "fake.id0").exists()
    assert mcp_api.inspect_database_lock(str(i64))["state"]["state"] == "packed"


def test_clear_stale_lock_refuses_without_packed_database(tmp_path: Path) -> None:
    header = bytearray(28)
    header[18] = 1
    header[19:28] = b"B-tree v2"
    id0 = tmp_path / "only.id0"
    id0.write_bytes(bytes(header))

    with pytest.raises(McpToolError, match="no packed"):
        mcp_api.clear_stale_lock(str(tmp_path / "only.i64"))

    assert id0.exists()
    assert list(tmp_path.iterdir()) == [id0]


def test_inspect_database_lock_reports_registered_owner(monkeypatch) -> None:
    monkeypatch.setattr(
        mcp_api,
        "probe_database_state",
        lambda _path: {
            "state": "in_use",
            "idb_path": "x.i64",
            "id0_path": "x.id0",
            "packed_database_exists": True,
            "unpacked_files": ["x.id0"],
            "dirty": None,
            "error": None,
        },
    )
    monkeypatch.setattr(
        mcp_api,
        "find_database_owner",
        lambda _path, timeout=1.0: SimpleNamespace(
            record_id="42-abcdef",
            pid=42,
            backend="idalib",
            idb_path="x.i64",
            exe_path="x.exe",
            id0_path="x.id0",
            managed=True,
        ),
    )

    info = mcp_api.inspect_database_lock("x.i64")

    assert info["state"]["state"] == "in_use"
    assert info["owner"]["pid"] == 42
    assert "pid 42" in info["hint"]
