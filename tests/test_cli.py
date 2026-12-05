"""Tests de l'interface en ligne de commande (codes de sortie et messages)."""

from __future__ import annotations

import os
import shutil
from pathlib import Path

import pytest

from labsecure.cli import EXIT_ERROR, EXIT_OK, EXIT_SECURITY, main
from labsecure.keys import certificate_fingerprint, PASSPHRASE_ENV


@pytest.fixture
def ws(world, tmp_path: Path) -> dict[str, Path]:
    """Espace de travail : chemins des clés de la session + dossiers temporaires."""
    return {
        "dir": tmp_path,
        "doc": tmp_path / "resultat.json",
        "audit": tmp_path / "logs" / "audit.jsonl",
        "replay": tmp_path / "logs" / "replay.json",
        "lab_key": world.lab.paths["private"],
        "lab_cert": world.lab.paths["cert"],
        "lab_pub": world.lab.paths["public"],
        "med_key": world.medecin.paths["private"],
        "med_pub": world.medecin.paths["public"],
        "other_cert": world.autre_labo.paths["cert"],
        "other_med_key": world.autre_medecin.paths["private"],
    }


def run(*args: object) -> int:
    return main([str(a) for a in args])


def test_sample_and_hash(ws, capsys) -> None:
    assert run("sample", "-o", ws["doc"]) == EXIT_OK
    assert run("hash", ws["doc"], "--write") == EXIT_OK
    assert run("hash", "--check", str(ws["doc"]) + ".sha256") == EXIT_OK
    assert "[VALIDE]" in capsys.readouterr().out
    ws["doc"].write_bytes(ws["doc"].read_bytes().replace(b"1.02", b"2.10"))
    assert run("hash", "--check", str(ws["doc"]) + ".sha256") == EXIT_SECURITY
    assert "[MODIFIÉ]" in capsys.readouterr().out


def test_sign_and_verify(ws, capsys) -> None:
    run("sample", "-o", ws["doc"])
    assert run("sign", ws["doc"], "--key", ws["lab_key"], "--audit", ws["audit"]) == EXIT_OK
    assert run("verify-sig", ws["doc"], "--cert", ws["lab_cert"], "--audit", ws["audit"], "--show-openssl") == EXIT_OK
    out = capsys.readouterr().out
    assert "Signature valide" in out and "openssl dgst" in out
    assert run("verify-sig", ws["doc"], "--cert", ws["lab_pub"], "--no-audit") == EXIT_OK  # clé publique seule
    assert run("verify-sig", ws["doc"], "--cert", ws["other_cert"], "--audit", ws["audit"]) == EXIT_SECURITY
    assert "[INVALIDE]" in capsys.readouterr().out
    assert run("audit-verify", ws["audit"]) == EXIT_OK


def test_verify_sig_with_pinned_fingerprint(world, ws) -> None:
    run("sample", "-o", ws["doc"])
    run("sign", ws["doc"], "--key", ws["lab_key"], "--no-audit")
    good = certificate_fingerprint(world.lab.cert)
    assert run("verify-sig", ws["doc"], "--cert", ws["lab_cert"], "--cert-fp", good, "--no-audit") == EXIT_OK
    assert run("verify-sig", ws["doc"], "--cert", ws["lab_cert"], "--cert-fp", "ab" * 32, "--no-audit") == EXIT_SECURITY


def test_seal_open_cycle(ws, capsys) -> None:
    run("sample", "-o", ws["doc"])
    env = ws["dir"] / "out" / "resultat.labsec"
    common = ["--audit", ws["audit"]]
    assert run("seal", ws["doc"], "--sender-key", ws["lab_key"], "--sender-cert", ws["lab_cert"],
               "--recipient", ws["med_pub"], "-o", env, *common) == EXIT_OK
    recu = ws["dir"] / "recu"
    open_args = ["open", env, "--recipient-key", ws["med_key"], "--lab-cert", ws["lab_cert"],
                 "--replay-db", ws["replay"], "-d", recu, *common]
    assert run(*open_args) == EXIT_OK
    assert (recu / "resultat.json").read_bytes() == ws["doc"].read_bytes()
    assert "Document reçu et vérifié" in capsys.readouterr().out
    assert run(*open_args) == EXIT_SECURITY  # rejeu
    assert "[REJEU]" in capsys.readouterr().out
    assert run("audit-verify", ws["audit"]) == EXIT_OK
    events = ws["audit"].read_text(encoding="utf-8")
    assert '"seal"' in events and '"open"' in events and "ReplayError" in events
    assert "Glycemie" not in events  # aucune donnée médicale dans le journal


def test_open_failures_exit_codes(ws) -> None:
    run("sample", "-o", ws["doc"])
    env = ws["dir"] / "r.labsec"
    run("seal", ws["doc"], "--sender-key", ws["lab_key"], "--sender-cert", ws["lab_cert"],
        "--recipient", ws["med_pub"], "-o", env, "--no-audit")
    base = ["--replay-db", ws["replay"], "-d", ws["dir"] / "recu", "--no-audit"]
    assert run("open", env, "--recipient-key", ws["other_med_key"], "--lab-cert", ws["lab_cert"], *base) == EXIT_SECURITY
    assert run("open", env, "--recipient-key", ws["med_key"], "--lab-cert", ws["other_cert"], *base) == EXIT_SECURITY
    assert run("open", ws["dir"] / "absent.labsec", "--recipient-key", ws["med_key"],
               "--lab-cert", ws["lab_cert"], *base) == EXIT_ERROR


def test_keygen_command(tmp_path: Path, capsys) -> None:
    assert run("keygen", "--name", "lab", "--dir", tmp_path) == EXIT_OK
    assert (tmp_path / "lab_private.pem").exists() and (tmp_path / "lab_cert.pem").exists()
    assert "Empreinte certificat" in capsys.readouterr().out
    assert run("keygen", "--name", "lab", "--dir", tmp_path) == EXIT_ERROR  # pas d'écrasement


def test_wrong_passphrase_is_error_not_security(ws, monkeypatch: pytest.MonkeyPatch) -> None:
    run("sample", "-o", ws["doc"])
    monkeypatch.setenv(PASSPHRASE_ENV, "mauvais-mot-de-passe")
    assert run("sign", ws["doc"], "--key", ws["lab_key"], "--no-audit") == EXIT_ERROR


def test_usage_errors_exit_1(capsys) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["commande-inconnue"])
    assert exc.value.code == EXIT_ERROR
    assert run("hash") == EXIT_ERROR


def test_audit_verify_detects_tampering(ws) -> None:
    run("sample", "-o", ws["doc"])
    run("sign", ws["doc"], "--key", ws["lab_key"], "--audit", ws["audit"])
    run("sign", ws["doc"], "--key", ws["lab_key"], "--audit", ws["audit"])
    text = ws["audit"].read_text(encoding="utf-8")
    ws["audit"].write_text(text.replace('"event": "sign"', '"event": "rien"', 1), encoding="utf-8")
    assert run("audit-verify", ws["audit"]) == EXIT_SECURITY
