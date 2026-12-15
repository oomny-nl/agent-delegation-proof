"""De demoregie: verwachtingen, bewijsrijen en samenvouwen van herhaalde rijen."""

from __future__ import annotations

import asyncio
import time
from pathlib import Path
from typing import Any

import pytest
from langchain_core.messages import ToolMessage
from rich.table import Table

from delegation_proof import demo
from delegation_proof.audit import Auditlog


def test_expected_in_order() -> None:
    demo.EVENTS[:] = [
        {"kind": "call", "tool": "read_case"},
        {"kind": "result", "tool": "read_case", "text": "{}"},
        {"kind": "presentation", "tool": "request_income", "disclosed": ["purpose"]},
        {"kind": "result", "tool": "request_income"},
        {"kind": "registry_denies", "text": "DENIED: case_outside_delegation"},
    ]
    demo.expected("s", [("result", "request_income"), ("registry_denies", "case_outside")])
    assert demo.EVENTS == []
    demo.EVENTS[:] = [{"kind": "registry_denies", "text": "x"}, {"kind": "result"}]
    with pytest.raises(demo.DemoMismatch, match="op plaats 1 verwacht result"):
        demo.expected("s", [("result", ""), ("registry_denies", "")])


@pytest.mark.parametrize(
    ("extra", "position"),
    [({"kind": "result", "tool": "request_income"}, 0), ({"kind": "result"}, 2)],
)
def test_expected_denies_one_unexpected_success(extra: dict[str, str], position: int) -> None:
    """Een extra succes vóór of na de verwachte beslissingen is een afwijking, geen deelmatch."""
    events = [
        {"kind": "result", "tool": "request_income"},
        {"kind": "registry_denies", "text": "DENIED: delegation_revoked"},
    ]
    events.insert(position, extra)
    demo.EVENTS[:] = events
    with pytest.raises(demo.DemoMismatch):
        demo.expected("s", [("result", "request_income"), ("registry_denies", "revoked")])
    assert demo.EVENTS == []


def test_expected_reports_missing_decision() -> None:
    demo.EVENTS[:] = [{"kind": "result", "tool": "request_income"}]
    with pytest.raises(demo.DemoMismatch, match="niet gezien"):
        demo.expected("s", [("result", "request_income"), ("registry_denies", "x")])


def test_row_and_collapse() -> None:
    record = {
        "timestamp": "2026-10-17T15:40:33+00:00",
        "organization": "lir",
        "event": "allowed",
        "tool": "request_income",
        "case_id": "2026-0142",
        "jti": "m-abcdefghijkl",
        "reason": "within_delegation",
    }
    row = demo._row(record)
    assert row[1:] == (
        "registry",
        "allowed",
        "request_income",
        "2026-0142",
        "m-abcdefgh",
        "within_delegation",
    )
    table = Table()
    for _ in range(7):
        table.add_column("k")
    demo._add_to(table, row, 3)
    demo._add_to(table, row, 0)
    demo._add_to(table, None, 0)
    assert table.row_count == 2
    assert table.columns[-1]._cells[0] == "within_delegation ×4"
    assert table.columns[-1]._cells[1] == "within_delegation"


def test_observer_registers(capsys: pytest.CaptureFixture[str]) -> None:
    demo.EVENTS.clear()
    demo.observer({"kind": "call", "tool": "request_income", "arguments": {"case_id": "2026-0142"}})
    demo.observer(
        {
            "kind": "presentation",
            "tool": "request_income",
            "disclosed": ["purpose", "income:read"],
        }
    )
    demo.observer(
        {
            "kind": "registry_denies",
            "tool": "request_income",
            "text": "DENIED door het register: delegation_revoked",
        }
    )
    demo.observer(
        {
            "kind": "result",
            "tool": "request_income",
            "text": '{"case_id": "2026-0142", "gross_per_month": 1430.0}',
        }
    )
    demo.observer({"kind": "result", "tool": "read_case", "text": '{"applicant": "J"}'})
    out = capsys.readouterr().out
    assert "wil request_income(2026-0142)" in out
    assert "purpose, income:read" in out
    assert "delegation_revoked" in out
    assert "1430.00 per maand" in out
    assert "dossier gelezen (J)" in out
    assert len(demo.EVENTS) == 5
    demo.EVENTS.clear()


def test_observer_shows_protocol_error_with_own_text(capsys: pytest.CaptureFixture[str]) -> None:
    demo.EVENTS.clear()
    demo.observer(
        {
            "kind": "registry_error",
            "tool": "request_income",
            "text": "protocolfout (MCP -32602): Unknown tool: x",
        }
    )
    out = capsys.readouterr().out
    assert "ERROR: protocolfout (MCP -32602): Unknown tool: x" in out
    assert "DENIES" not in out
    demo.EVENTS.clear()


def _log(path: Path, *records: dict[str, Any]) -> Path:
    log = Auditlog(path, "lir")
    for fields in records:
        log.write(**fields)
    return path


def test_verify_log_requires_existing_populated_and_complete_log(tmp_path: Path) -> None:
    """Een ontbrekend of leeg log is geen bewijs, ook al is een lege keten technisch intact."""
    expected = [
        {"event": "allowed", "jti": "m-1"},
        {"event": "denied", "reason": "delegation_revoked", "jti": "m-1"},
    ]
    with pytest.raises(demo.DemoMismatch, match="ontbreekt"):
        demo.verify_log("registry", tmp_path / "gone.jsonl", expected)
    (tmp_path / "empty.jsonl").touch()
    with pytest.raises(demo.DemoMismatch, match="leeg"):
        demo.verify_log("registry", tmp_path / "empty.jsonl", expected)
    partly = _log(tmp_path / "partly.jsonl", {"event": "allowed", "jti": "m-1"})
    with pytest.raises(demo.DemoMismatch, match="delegation_revoked"):
        demo.verify_log("registry", partly, expected)
    inverted = _log(
        tmp_path / "inverted.jsonl",
        {"event": "denied", "reason": "delegation_revoked", "jti": "m-1"},
        {"event": "allowed", "jti": "m-1"},
    )
    with pytest.raises(demo.DemoMismatch, match="niet op zijn plaats"):
        demo.verify_log("registry", inverted, expected)
    other_delegation = _log(
        tmp_path / "other.jsonl",
        {"event": "allowed", "jti": "m-1"},
        {"event": "denied", "reason": "delegation_revoked", "jti": "m-2"},
    )
    with pytest.raises(demo.DemoMismatch, match="ontbreekt of staat niet"):
        demo.verify_log("registry", other_delegation, expected)
    correct = _log(
        tmp_path / "correct.jsonl",
        {"event": "allowed", "jti": "m-1"},
        {"event": "allowed", "jti": "m-1"},  # binnen het cache-interval: mag ertussen
        {"event": "denied", "reason": "delegation_revoked", "jti": "m-1", "tool": "t"},
    )
    assert len(demo.verify_log("registry", correct, expected)) == 3
    rules = correct.read_text(encoding="utf-8").splitlines()
    correct.write_text("\n".join([rules[0], rules[2]]) + "\n", encoding="utf-8")
    with pytest.raises(demo.DemoMismatch, match="auditketen registry"):
        demo.verify_log("registry", correct, expected)


class _ToolClient:
    def __init__(self, statuses: list[str]) -> None:
        self.statuses = statuses

    async def execute(self, name: str, arguments: dict[str, Any]) -> ToolMessage:
        return ToolMessage("x", tool_call_id="c", status=self.statuses.pop(0))


def test_until_denied_guards_the_ttl_boundary(monkeypatch: pytest.MonkeyPatch) -> None:
    """Na `ttl` seconden mag geen aanroep meer slagen; daarvoor wel (gecachete statuslijst)."""

    async def no_pause(_: float) -> None:
        return None

    monkeypatch.setattr(demo.asyncio, "sleep", no_pause)
    monkeypatch.setattr(demo, "STATUS_TTL_S", 5)
    now = time.time()
    tool_client: Any = _ToolClient(["success", "success", "error"])
    denied_op, last = asyncio.run(demo._until_denied(tool_client, "2026-0142", now))
    assert last is not None
    assert now <= last <= denied_op
    too_late: Any = _ToolClient(["success"])
    with pytest.raises(demo.DemoMismatch, match="later dan de ttl van 5 s"):
        asyncio.run(demo._until_denied(too_late, "2026-0142", now - 5))
    immediately: Any = _ToolClient(["error"])
    _, no = asyncio.run(demo._until_denied(immediately, "2026-0142", now))
    assert no is None
