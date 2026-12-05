"""Tests de la couche de service de l'interface graphique (app/services.py)."""

from __future__ import annotations

import json
import secrets
import sys
from pathlib import Path
from typing import Iterator

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "app"))
import services as sv  # noqa: E402

from labsecure.errors import LabSecError  # noqa: E402
from labsecure.hashing import sha256_bytes  # noqa: E402


@pytest.fixture(scope="module")
def ws() -> Iterator[sv.Workspace]:
    workspace = sv.Workspace.create(secrets.token_urlsafe(16))
    for name in ("lab", "medecin", sv.FAKE_LAB):
        workspace.create_identity(name)
    yield workspace
    workspace.cleanup()


@pytest.fixture
def result() -> dict:
    return sv.new_result()


def test_workspace_rejects_short_passphrase() -> None:
    with pytest.raises(LabSecError, match="trop court"):
        sv.Workspace.create("court")


def test_identity_info(ws: sv.Workspace) -> None:
    info = ws.identity_info("lab")
    assert "BioCarthage" in info["Nom commun (CN)"]
    assert "CN=" in info["Sujet"] and "auto-signé" in info["Émetteur"]
    assert info["Algorithme"].startswith("RSA-3072")
    assert len(info["Empreinte du certificat (SHA-256)"]) == 95  # 32 octets "AB:" * 32 - 1


def test_require_missing_identity(ws: sv.Workspace) -> None:
    with pytest.raises(LabSecError, match="manquantes"):
        ws.require("inconnu")


def test_rows_roundtrip_keeps_document_identical(result: dict) -> None:
    rows = sv.result_rows(result)
    assert {"Analyse", "Valeur", "Unité", "Référence"} <= rows[0].keys()
    floated = [dict(r, Valeur=float(r["Valeur"])) for r in rows]  # comme pandas
    assert sv.document_bytes(sv.rows_to_result(result, floated)) == sv.document_bytes(result)


def test_rows_edit_changes_value(result: dict) -> None:
    rows = sv.result_rows(result)
    rows[0]["Valeur"] = 2.10
    edited = sv.rows_to_result(result, rows)
    assert sv.glycemia(edited)[1] == 2.10
    assert sv.document_bytes(edited) != sv.document_bytes(result)


def test_seal_then_open_valid(ws: sv.Workspace, result: dict) -> None:
    doc = sv.document_bytes(result)
    sealed = sv.seal_document(ws, doc)
    assert sealed.path.exists() and sealed.sha256 == sha256_bytes(doc)
    assert sealed.wrapped_key_bytes == 384 and len(sealed.nonce_hex) == 24
    outcome = sv.open_document(ws, sealed.envelope, label="t")
    assert outcome.verdict.ok and outcome.verdict.title == "VALIDE"
    assert outcome.opened is not None and outcome.opened.content == doc
    assert all(status == "ok" for _, status in outcome.verdict.steps)


def test_open_imported_bytes(ws: sv.Workspace, result: dict) -> None:
    sealed = sv.seal_document(ws, sv.document_bytes(result))
    env = sv.parse_envelope_bytes(ws, sealed.path.read_bytes(), "x.labsec")
    assert sv.open_document(ws, env).verdict.ok


def test_t2(ws: sv.Workspace, result: dict) -> None:
    r = sv.attack_t2(ws, result)
    assert r.before["SHA-256"] != r.after["SHA-256"]
    assert [v.ok for _, v in r.checks] == [False, False] and r.blocked
    assert r.checks[0][1].title == "MODIFIÉ" and r.checks[1][1].title == "INVALIDE"


def test_t3_gcm(ws: sv.Workspace, result: dict) -> None:
    sealed = sv.seal_document(ws, sv.document_bytes(result))
    r = sv.attack_t3(ws, sealed.envelope)
    verdict = r.checks[0][1]
    assert not verdict.ok and "GCM" in verdict.reason
    assert dict(verdict.steps)["Tag d'authentification AES-256-GCM"] == "fail"
    assert dict(verdict.steps)["Certificat du laboratoire (confiance)"] == "ok"


def test_t4_fake_lab(ws: sv.Workspace, result: dict) -> None:
    r = sv.attack_t4(ws, result)
    assert r.checks[0][1].title == "NON FIABLE" and r.checks[0][1].exception == "TrustError"


def test_t5_wrong_key(ws: sv.Workspace, result: dict) -> None:
    sealed = sv.seal_document(ws, sv.document_bytes(result))
    r = sv.attack_t5(ws, sealed.envelope)
    verdict = r.checks[0][1]
    assert r.blocked and verdict.title == "DÉCHIFFREMENT IMPOSSIBLE"
    assert verdict.exception == "DecryptionError"
    assert dict(verdict.steps)["Clé du destinataire (RSA-OAEP)"] == "fail"
    # La tentative n'a pas « consommé » le doc_id : le vrai médecin peut toujours ouvrir.
    assert sv.open_document(ws, sealed.envelope).verdict.ok


def test_t6(ws: sv.Workspace, result: dict) -> None:
    r = sv.attack_t6(ws, result)
    assert [v.ok for _, v in r.checks] == [True, False]  # hash « OK », signature invalide


def test_t8_replay(ws: sv.Workspace, result: dict) -> None:
    r = sv.attack_t8(ws, result)
    assert r.checks[0][1].ok and r.checks[1][1].title == "REJEU"


def test_t7_avalanche(result: dict) -> None:
    a = sv.avalanche(sv.document_bytes(result))
    assert a.original != a.modified and 80 <= a.bits <= 176
    assert a.hex_chars == len(a.positions) > 40


def test_wrong_recipient_verdict(ws: sv.Workspace, result: dict) -> None:
    sealed = sv.seal_document(ws, sv.document_bytes(result))
    outcome = sv.open_document(ws, sealed.envelope, recipient=sv.FAKE_LAB)  # clé d'un autre
    assert outcome.verdict.title == "DÉCHIFFREMENT IMPOSSIBLE"


def test_audit_view_verify_and_tamper(ws: sv.Workspace) -> None:
    entries = sv.audit_entries(ws)
    events = {e["Opération"] for e in entries}
    assert {"keygen", "seal", "open", "open_refused"} <= events
    assert "Glycemie" not in json.dumps(entries)  # pas de données médicales
    assert sv.check_audit(ws).ok
    message = sv.tamper_audit(ws)
    assert "remplacé" in message
    verdict = sv.check_audit(ws)
    assert not verdict.ok and "FALSIFIÉ" in verdict.reason and "journal" in verdict.mechanism
