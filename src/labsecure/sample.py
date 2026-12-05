"""Génération d'un résultat d'analyses 100 % FICTIF (aucune donnée réelle).

La glycémie vaut 1.02 g/L : le scénario T2 la remplace par 2.10 pour simuler une
falsification dangereuse (un patient normal deviendrait « diabétique »).
"""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path
from typing import Any


def _analyse(nom: str, valeur: float | int, unite: str, reference: str, statut: str = "normal") -> dict[str, Any]:
    return {"nom": nom, "valeur": valeur, "unite": unite, "valeurs_reference": reference, "statut": statut}


def build_sample_result(date: dt.date | None = None, dossier: str = "LAB-2026-004217") -> dict[str, Any]:
    """Construit le résultat fictif (dictionnaire JSON-sérialisable)."""
    date = date or dt.date.today()
    return {
        "avertissement": "DONNEES 100 % FICTIVES - projet pedagogique ISTMT, ne pas utiliser a des fins medicales",
        "laboratoire": {
            "nom": "Laboratoire FICTIF BioCarthage",
            "adresse": "10, rue Imaginaire, 1000 Tunis, Tunisie (adresse fictive)",
            "telephone": "+216 00 000 000",
            "biologiste": "Dr Biologiste FICTIF",
        },
        "dossier": dossier,
        "date_prelevement": date.isoformat(),
        "date_resultat": date.isoformat(),
        "patient": {
            "identifiant": "PAT-FICTIF-0001",
            "nom": "FICTIF",
            "prenom": "Patient",
            "date_naissance": "1980-01-01",
            "sexe": "M",
        },
        "medecin_prescripteur": "Dr Medecin FICTIF",
        "analyses": [
            {
                "categorie": "Biochimie",
                "resultats": [
                    _analyse("Glycemie a jeun", 1.02, "g/L", "0.70 - 1.10"),
                    _analyse("HbA1c", 5.6, "%", "4.0 - 6.0"),
                    _analyse("Creatinine", 9.4, "mg/L", "7.0 - 13.0"),
                    _analyse("Uree", 0.31, "g/L", "0.15 - 0.45"),
                    _analyse("Cholesterol total", 1.86, "g/L", "< 2.00"),
                    _analyse("Triglycerides", 1.24, "g/L", "< 1.50"),
                ],
            },
            {
                "categorie": "Numeration Formule Sanguine (NFS)",
                "resultats": [
                    _analyse("Hematies", 4.9, "10^6/uL", "4.5 - 5.9"),
                    _analyse("Hemoglobine", 14.3, "g/dL", "13.0 - 17.0"),
                    _analyse("Hematocrite", 42.8, "%", "40.0 - 52.0"),
                    _analyse("Leucocytes", 6.8, "10^3/uL", "4.0 - 10.0"),
                    _analyse("Plaquettes", 245, "10^3/uL", "150 - 400"),
                ],
            },
        ],
        "conclusion": "Bilan dans les valeurs de reference.",
        "validation": {"biologiste": "Dr Biologiste FICTIF", "date": date.isoformat()},
    }


def serialize_result(result: dict[str, Any]) -> bytes:
    """Sérialise un résultat (JSON indenté, UTF-8, fins de ligne LF) : octets identiques partout."""
    return (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sample_bytes(date: dt.date | None = None) -> bytes:
    """Le résultat fictif sérialisé."""
    return serialize_result(build_sample_result(date))


def write_sample(path: str | Path, date: dt.date | None = None) -> Path:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(sample_bytes(date))
    return path
