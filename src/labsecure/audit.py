"""Journal d'audit JSONL chaîné par hash (principe d'une « blockchain » minimale).

Chaque ligne est un objet JSON :
    {"index": n, "timestamp": ..., "event": ..., "details": {...},
     "prev_hash": <hash de l'entrée n-1>, "hash": SHA-256(entrée sans "hash")}

Modifier, supprimer, insérer ou réordonner une entrée casse la chaîne : verify_audit_log
le détecte. Limite : la suppression des DERNIÈRES lignes n'est détectable que si l'on a
conservé ailleurs le dernier hash (« ancrage » externe) — voir README.

On n'écrit aucune donnée médicale dans le journal : seulement des identifiants et empreintes.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ._common import canonical_json, utc_now_iso
from .errors import IntegrityError, LabSecError
from .hashing import digests_equal, sha256_bytes

GENESIS_HASH = "0" * 64  # « hash précédent » de la toute première entrée


def entry_hash(entry: dict[str, Any]) -> str:
    """Hash d'une entrée = SHA-256 de sa forme canonique, sans le champ 'hash'."""
    body = {k: v for k, v in entry.items() if k != "hash"}
    return sha256_bytes(canonical_json(body))


class AuditLog:
    """Journal en ajout seul (append-only)."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _tail(self) -> tuple[str, int]:
        """Renvoie (hash de la dernière entrée, prochain index)."""
        if not self.path.exists():
            return GENESIS_HASH, 0
        lines = [ln for ln in self.path.read_text(encoding="utf-8").splitlines() if ln.strip()]
        if not lines:
            return GENESIS_HASH, 0
        try:
            last = json.loads(lines[-1])
            return str(last["hash"]), int(last["index"]) + 1
        except (json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
            raise IntegrityError("Dernière entrée du journal illisible : journal corrompu.") from exc

    def append(self, event: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
        prev_hash, index = self._tail()
        entry: dict[str, Any] = {
            "index": index,
            "timestamp": utc_now_iso(),
            "event": event,
            "details": details or {},
            "prev_hash": prev_hash,
        }
        entry["hash"] = entry_hash(entry)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with open(self.path, "a", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        return entry


def verify_audit_log(path: str | Path) -> int:
    """Vérifie toute la chaîne ; renvoie le nombre d'entrées ou lève IntegrityError."""
    path = Path(path)
    if not path.exists():
        raise LabSecError(f"Journal introuvable : {path}")
    prev_hash, expected_index, count = GENESIS_HASH, 0, 0
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            entry = json.loads(line)
            stored = str(entry["hash"])
            index = entry["index"]
            previous = entry["prev_hash"]
        except (json.JSONDecodeError, KeyError, TypeError) as exc:
            raise IntegrityError(f"Journal FALSIFIÉ : ligne {lineno} illisible.") from exc
        if index != expected_index:
            raise IntegrityError(
                f"Journal FALSIFIÉ : ligne {lineno}, index {index} au lieu de {expected_index} "
                "(entrée supprimée, insérée ou déplacée)."
            )
        if previous != prev_hash:
            raise IntegrityError(f"Journal FALSIFIÉ : ligne {lineno}, chaînage rompu (prev_hash incorrect).")
        if not digests_equal(entry_hash(entry), stored):
            raise IntegrityError(f"Journal FALSIFIÉ : ligne {lineno}, contenu modifié (hash incorrect).")
        prev_hash, expected_index, count = stored, expected_index + 1, count + 1
    return count
