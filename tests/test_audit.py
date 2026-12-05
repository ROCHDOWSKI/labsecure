"""Tests unitaires : audit.py"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from labsecure.audit import GENESIS_HASH, AuditLog, entry_hash, verify_audit_log
from labsecure.errors import IntegrityError, LabSecError


@pytest.fixture
def log(tmp_path: Path) -> AuditLog:
    audit = AuditLog(tmp_path / "logs" / "audit.jsonl")
    audit.append("seal", {"doc_id": "a"})
    audit.append("open", {"doc_id": "a", "result": "ok"})
    audit.append("open_refused", {"doc_id": "b", "reason": "SignatureError"})
    return audit


def _lines(log: AuditLog) -> list[str]:
    return log.path.read_text(encoding="utf-8").splitlines()


def _write(log: AuditLog, lines: list[str]) -> None:
    log.path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def test_chain_structure(log: AuditLog) -> None:
    entries = [json.loads(line) for line in _lines(log)]
    assert entries[0]["prev_hash"] == GENESIS_HASH
    for prev, cur in zip(entries, entries[1:]):
        assert cur["prev_hash"] == prev["hash"]
        assert cur["index"] == prev["index"] + 1
    assert all(e["hash"] == entry_hash(e) for e in entries)


def test_verify_ok(log: AuditLog) -> None:
    assert verify_audit_log(log.path) == 3


def test_modified_entry_detected(log: AuditLog) -> None:
    lines = _lines(log)
    lines[2] = lines[2].replace("open_refused", "open").replace("SignatureError", "aucune")
    _write(log, lines)
    with pytest.raises(IntegrityError, match="ligne 3"):
        verify_audit_log(log.path)


def test_modified_entry_with_recomputed_hash_detected(log: AuditLog) -> None:
    """Même si l'attaquant recalcule le hash de l'entrée modifiée, le chaînage casse ensuite."""
    lines = _lines(log)
    entry = json.loads(lines[1])
    entry["details"]["result"] = "refused"
    entry["hash"] = entry_hash(entry)
    lines[1] = json.dumps(entry, sort_keys=True)
    _write(log, lines)
    with pytest.raises(IntegrityError, match="ligne 3.*chaînage"):
        verify_audit_log(log.path)


def test_deleted_entry_detected(log: AuditLog) -> None:
    lines = _lines(log)
    del lines[1]
    _write(log, lines)
    with pytest.raises(IntegrityError):
        verify_audit_log(log.path)


def test_reordered_entries_detected(log: AuditLog) -> None:
    lines = _lines(log)
    lines[0], lines[1] = lines[1], lines[0]
    _write(log, lines)
    with pytest.raises(IntegrityError):
        verify_audit_log(log.path)


def test_garbage_line_detected(log: AuditLog) -> None:
    _write(log, _lines(log) + ["pas du json"])
    with pytest.raises(IntegrityError, match="illisible"):
        verify_audit_log(log.path)


def test_append_continues_chain_after_reload(log: AuditLog) -> None:
    AuditLog(log.path).append("audit_verify")
    assert verify_audit_log(log.path) == 4


def test_missing_log(tmp_path: Path) -> None:
    with pytest.raises(LabSecError):
        verify_audit_log(tmp_path / "absent.jsonl")
