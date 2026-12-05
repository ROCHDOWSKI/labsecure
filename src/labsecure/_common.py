"""Petites fonctions utilitaires partagées (JSON canonique, base64, horodatage)."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import json
from typing import Any

from .errors import IntegrityError


def canonical_json(obj: Any) -> bytes:
    """Sérialisation JSON *canonique* : clés triées, sans espaces, UTF-8.

    Deux objets égaux donnent toujours exactement les mêmes octets : on peut donc
    les hacher, les signer ou les passer en AAD de façon reproductible.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def utc_now_iso() -> str:
    """Horodatage UTC au format ISO 8601, ex. 2026-12-05T10:15:00Z."""
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def b64e(data: bytes) -> str:
    """Encode des octets en base64 (texte ASCII) pour les stocker dans du JSON."""
    return base64.b64encode(data).decode("ascii")


def b64d(text: Any, what: str = "donnée") -> bytes:
    """Décode du base64 de façon stricte ; toute anomalie = enveloppe altérée."""
    if not isinstance(text, str):
        raise IntegrityError(f"Champ base64 manquant ou invalide ({what}).")
    try:
        return base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
        raise IntegrityError(f"Encodage base64 invalide ({what}).") from exc
