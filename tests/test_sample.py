"""Tests unitaires : sample.py"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from labsecure.sample import build_sample_result, sample_bytes, write_sample


def test_sample_content() -> None:
    result = build_sample_result(dt.date(2026, 12, 5))
    assert "FICTIVES" in result["avertissement"]
    assert "Tunis" in result["laboratoire"]["adresse"]
    assert result["patient"]["nom"] == "FICTIF"
    noms = {a["nom"] for cat in result["analyses"] for a in cat["resultats"]}
    assert {"Glycemie a jeun", "HbA1c", "Creatinine", "Hemoglobine", "Leucocytes", "Plaquettes"} <= noms
    for cat in result["analyses"]:
        for a in cat["resultats"]:
            assert {"valeur", "unite", "valeurs_reference"} <= a.keys()


def test_glycemia_value_unique_for_t2() -> None:
    data = sample_bytes(dt.date(2026, 12, 5))
    assert data.count(b"1.02") == 1  # la falsification de T2 ne touche que la glycémie
    assert data.count(b"2.10") == 0


def test_write_sample_is_valid_json(tmp_path: Path) -> None:
    path = write_sample(tmp_path / "out" / "resultat.json")
    assert json.loads(path.read_text(encoding="utf-8"))["dossier"].startswith("LAB-")
    assert b"\r\n" not in path.read_bytes()  # octets identiques sous Windows et Linux
