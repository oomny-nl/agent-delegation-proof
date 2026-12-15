"""Auditlog: hashketen schrijven, lezen, controleren en manipulatie herkennen."""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import pytest

from delegation_proof import audit
from delegation_proof.audit import GENESIS, Auditlog, chain_hash, read, verify
from tests.unit.conftest import FullVolume


def test_chain_is_intact_and_resumed_after_restart(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    r1 = log.write(event="request", delegation="m-1")
    r2 = log.write(event="consent", delegation="m-1")
    assert r1["number"] == 1
    assert r1["previous"] == GENESIS
    assert r2["previous"] == r1["hash"]
    assert r1["organization"] == "lindevoort"

    log2 = Auditlog(path, "lindevoort")
    r3 = log2.write(event="revocation", delegation="m-1")
    assert r3["number"] == 3
    assert r3["previous"] == r2["hash"]
    assert verify(read(path)) == (True, "intact")


def test_changed_record_breaks_the_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lir")
    log.write(decision="allowed")
    log.write(decision="denied")
    records = read(path)
    records[1]["decision"] = "allowed"
    ok, message = verify(records)
    assert not ok
    assert "record 2 is gewijzigd" in message


def test_omitted_record_breaks_the_chain(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lir")
    for i in range(3):
        log.write(number_test=i)
    records = read(path)
    del records[1]
    ok, message = verify(records)
    assert not ok
    assert "record 2" in message


def test_removed_tail_remains_unnoticed(tmp_path: Path) -> None:
    """Bekende beperking (ONTWERP §9): zonder extern anker valideert een afgeknotte keten."""
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lir")
    for i in range(3):
        log.write(number_test=i)
    records = read(path)[:2]
    assert verify(records) == (True, "intact")


def test_chain_hash_is_deterministic_and_ignores_hash_field_name() -> None:
    record = {"number": 1, "a": 1, "b": [1, 2]}
    h = chain_hash(GENESIS, record)
    assert h == chain_hash(GENESIS, {**record, "hash": "x"})
    assert h == chain_hash(GENESIS, json.loads(json.dumps(record)))
    assert h != chain_hash("1" * 64, record)


def test_restore_partial_log_entry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    log.write_outgoing(1, {"event": "request"})
    before = path.read_bytes()
    boundary = FullVolume(monkeypatch, path, part=20)
    with pytest.raises(OSError, match="No space"):
        log.write_outgoing(2, {"event": "issued"})
    assert path.read_bytes() == before  # de halve regel is weg
    boundary.active = False
    assert log.write_outgoing(2, {"event": "issued"}) is not None
    assert log.write_outgoing(2, {"event": "issued"}) is None  # één keer
    records = read(path)
    assert [(r["number"], r["outgoing"]) for r in records] == [(1, 1), (2, 2)]
    assert verify(records) == (True, "intact")
    Auditlog(path, "lindevoort")  # herstart leest het bestand zonder fout


def test_error_at_fsync_after_complete_rule_returns_no_duplicate_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """De regel staat er helemaal, maar `fsync` faalt: niet bevestigd, dus terugzetten."""
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    log.write_outgoing(1, {"event": "request"})
    real, attempts = audit.os.fsync, []

    def fsync(fd: int) -> None:
        attempts.append(fd)
        if len(attempts) == 1:
            raise OSError(5, "Input/output error")
        real(fd)

    monkeypatch.setattr(audit.os, "fsync", fsync)
    with pytest.raises(OSError, match="Input/output"):
        log.write_outgoing(2, {"event": "issued"})
    assert len(read(path)) == 1
    log.write_outgoing(2, {"event": "issued"})
    records = read(path)
    assert [r["outgoing"] for r in records] == [1, 2]
    assert verify(records) == (True, "intact")


def test_incomplete_last_rule_becomes_at_the_start_removed(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Een crash midden in een append laat een regel zonder einde achter; nooit bevestigd."""
    path = tmp_path / "audit.jsonl"
    Auditlog(path, "lindevoort").write_outgoing(1, {"event": "request"})
    with path.open("ab") as f:
        f.write(b'{"nr": 2, "tijd": "2026-')
    with caplog.at_level(logging.WARNING, logger="delegation_proof.audit"):
        log = Auditlog(path, "lindevoort")
    assert "onvolledige laatste regel (24 bytes) verwijderd" in caplog.text
    log.write_outgoing(2, {"event": "issued"})
    records = read(path)
    assert [r["number"] for r in records] == [1, 2]
    assert verify(records) == (True, "intact")


def test_failed_restore_restores_at_the_next_append(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    log.write_outgoing(1, {"event": "request"})
    boundary = FullVolume(monkeypatch, path, part=20, truncate_fails=True)
    with pytest.raises(OSError, match="No space") as info:
        log.write_outgoing(2, {"event": "issued"})
    assert "terugzetten van het auditlog mislukte ook" in str(info.value.__notes__)
    assert not path.read_bytes().endswith(b"\n")  # de halve regel staat er nog
    boundary.active = False
    log.write_outgoing(2, {"event": "issued"})
    records = read(path)
    assert [(r["number"], r["outgoing"]) for r in records] == [(1, 1), (2, 2)]
    assert verify(records) == (True, "intact")


def test_error_at_close_after_complete_rule_returns_no_duplicate_number(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """De regel staat al op schijf als het sluiten faalt; de volgende append telt hem mee."""
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    log.write_outgoing(1, {"event": "request"})
    boundary = FullVolume(monkeypatch, path, part=None, close_fails=True)
    with pytest.raises(OSError, match="Input/output"):
        log.write_outgoing(2, {"event": "issued"})
    boundary.active = False
    assert log.write_outgoing(2, {"event": "issued"}) is None  # stond er al
    log.write(event="daarna")
    records = read(path)
    assert [(r["number"], r.get("outgoing")) for r in records] == [(1, 1), (2, 2), (3, None)]
    assert verify(records) == (True, "intact")


def test_complete_rule_that_not_back_too_set_is_becomes_not_duplicate_written(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """fsync faalt na een volledige regel en ook het terugzetten mislukt: de regel blijft staan."""
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    log.write_outgoing(1, {"event": "request"})
    boundary = FullVolume(monkeypatch, path, part=None, truncate_fails=True)
    real_fsync, errors = os.fsync, [OSError(5, "Input/output error")]

    def fsync(fd: int) -> None:
        if errors:
            raise errors.pop()
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", fsync)
    with pytest.raises(OSError, match="Input/output") as info:
        log.write_outgoing(2, {"event": "issued"})
    assert "terugzetten van het auditlog mislukte ook" in " ".join(info.value.__notes__)
    boundary.active = False
    assert log.write_outgoing(2, {"event": "issued"}) is None  # stond er al
    log.write(event="daarna")
    records = read(path)
    assert [(r["number"], r.get("outgoing")) for r in records] == [(1, 1), (2, 2), (3, None)]
    assert verify(records) == (True, "intact")


def test_outboxevent_keeps_are_own_timestamp(tmp_path: Path) -> None:
    path = tmp_path / "audit.jsonl"
    log = Auditlog(path, "lindevoort")
    record = log.write_outgoing(1, {"timestamp": "2026-01-01T00:00:00.000+00:00", "event": "x"})
    assert record is not None
    assert record["timestamp"] == "2026-01-01T00:00:00.000+00:00"
    assert record["written"] > record["timestamp"]
