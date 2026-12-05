"""Couche de service de l'interface graphique (sans NiceGUI, testable avec pytest).

AUCUNE cryptographie ici : uniquement des appels aux fonctions du package labsecure
(keys, hashing, signing, encryption, envelope, audit). Ce module ne fait qu'organiser
les appels, gérer un dossier de travail temporaire et traduire les exceptions en verdicts
lisibles pour l'interface.
"""

from __future__ import annotations

import base64
import copy
import json
import shutil
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT / "src") not in sys.path:  # fonctionne même sans « pip install -e . »
    sys.path.insert(0, str(ROOT / "src"))

from labsecure.audit import AuditLog, verify_audit_log  # noqa: E402
from labsecure.cli import failure_label  # noqa: E402
from labsecure.envelope import (  # noqa: E402
    OpenedDocument,
    ReplayDB,
    load_envelope,
    open_envelope,
    save_envelope,
    seal,
)
from labsecure.errors import (  # noqa: E402
    DecryptionError,
    IntegrityError,
    LabSecError,
    ReplayError,
    SecurityError,
    SignatureError,
    TrustError,
)
from labsecure.hashing import (  # noqa: E402
    bit_difference,
    sha256_bytes,
    sha256_file,
    verify_sha256_file,
    write_sha256_file,
)
from labsecure.keys import (  # noqa: E402
    DEFAULT_COMMON_NAMES,
    MIN_PASSPHRASE_LEN,
    certificate_common_name,
    certificate_fingerprint,
    format_fingerprint,
    generate_identity,
    identity_paths,
    load_certificate,
    load_private_key,
    load_public_key,
    public_key_fingerprint,
)
from labsecure.sample import build_sample_result, serialize_result  # noqa: E402
from labsecure.signing import sign_file, verify_file  # noqa: E402

FAKE_LAB = "autre_labo"
IDENTITIES: dict[str, str] = {
    "lab": DEFAULT_COMMON_NAMES["lab"],
    "medecin": DEFAULT_COMMON_NAMES["medecin"],
    FAKE_LAB: "Laboratoire FICTIF Pirate",
}

# Étapes de vérification côté médecin, dans l'ordre exact de open_envelope().
OPEN_STEPS = [
    "Structure de l'enveloppe",
    "Certificat du laboratoire (confiance)",
    "Clé du destinataire (RSA-OAEP)",
    "Tag d'authentification AES-256-GCM",
    "Empreinte SHA-256",
    "Signature RSA-PSS du laboratoire",
    "Anti-rejeu (doc_id)",
]


# --------------------------------------------------------------------------- verdicts
@dataclass
class Verdict:
    """Résultat d'un contrôle, prêt à afficher (carte verte ou rouge)."""

    ok: bool
    title: str  # VALIDE, MODIFIÉ, INVALIDE, NON FIABLE, REJEU, DÉCHIFFREMENT IMPOSSIBLE
    reason: str  # message exact de l'exception (ou du succès)
    mechanism: str = ""  # mécanisme qui a détecté (ou validé)
    exception: str = ""  # nom de l'exception levée
    steps: list[tuple[str, str]] = field(default_factory=list)  # (étape, "ok" | "fail" | "skip")


def failed_step(exc: SecurityError) -> int:
    """Index (dans OPEN_STEPS) de l'étape qui a échoué, d'après le type d'exception."""
    message = str(exc)
    if isinstance(exc, TrustError):
        return 1
    if isinstance(exc, DecryptionError):
        return 2
    if isinstance(exc, IntegrityError):
        if "GCM" in message:
            return 3
        if "SHA-256" in message:
            return 4
        return 0
    if isinstance(exc, SignatureError):
        return 5
    if isinstance(exc, ReplayError):
        return 6
    return 0


MECHANISMS = {
    0: "Contrôle de structure de l'enveloppe",
    1: "Certificat X.509 du laboratoire (empreinte de confiance)",
    2: "Chiffrement de la clé AES pour le destinataire (RSA-OAEP)",
    3: "Tag d'authentification AES-256-GCM",
    4: "Empreinte SHA-256 (comparaison à temps constant)",
    5: "Signature numérique RSA-PSS-SHA256",
    6: "Base anti-rejeu des doc_id",
}


def verdict_from_exception(exc: SecurityError, with_steps: bool = False) -> Verdict:
    idx = failed_step(exc)
    steps: list[tuple[str, str]] = []
    if with_steps:
        steps = [(name, "ok" if i < idx else "fail" if i == idx else "skip") for i, name in enumerate(OPEN_STEPS)]
    mechanism = MECHANISMS[idx]
    if isinstance(exc, SignatureError) and not with_steps:
        mechanism = MECHANISMS[5]
    if isinstance(exc, IntegrityError) and "Journal" in str(exc):
        mechanism = "Chaînage par hash du journal d'audit"
    return Verdict(False, failure_label(exc), str(exc), mechanism, type(exc).__name__, steps)


def success(reason: str, mechanism: str = "", with_steps: bool = False) -> Verdict:
    steps = [(name, "ok") for name in OPEN_STEPS] if with_steps else []
    return Verdict(True, "VALIDE", reason, mechanism, "", steps)


# --------------------------------------------------------------------------- espace de travail
@dataclass
class Workspace:
    """Dossier de travail temporaire d'une session de l'interface."""

    root: Path
    passphrase: bytes

    @classmethod
    def create(cls, passphrase: str) -> "Workspace":
        if len(passphrase) < MIN_PASSPHRASE_LEN:
            raise LabSecError(f"Mot de passe trop court (minimum {MIN_PASSPHRASE_LEN} caractères).")
        root = Path(tempfile.mkdtemp(prefix="labsec_ui_"))
        for sub in ("keys", "out", "logs", "attaques"):
            (root / sub).mkdir()
        return cls(root=root, passphrase=passphrase.encode("utf-8"))

    def cleanup(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    # chemins
    @property
    def keys_dir(self) -> Path:
        return self.root / "keys"

    @property
    def out_dir(self) -> Path:
        return self.root / "out"

    @property
    def attack_dir(self) -> Path:
        return self.root / "attaques"

    @property
    def audit_path(self) -> Path:
        return self.root / "logs" / "audit.jsonl"

    @property
    def audit(self) -> AuditLog:
        return AuditLog(self.audit_path)

    @property
    def replay_db(self) -> ReplayDB:
        return ReplayDB(self.root / "logs" / "replay_db.json")

    # identités
    def has_identity(self, name: str) -> bool:
        return all(p.exists() for p in identity_paths(name, self.keys_dir).values())

    def create_identity(self, name: str) -> dict[str, str]:
        generate_identity(name, self.keys_dir, self.passphrase, common_name=IDENTITIES.get(name), overwrite=True)
        self.audit.append("keygen", {"identity": name})
        return self.identity_info(name)

    def identity_info(self, name: str) -> dict[str, str]:
        cert = self.cert(name)
        return {
            "Nom commun (CN)": certificate_common_name(cert),
            "Sujet": cert.subject.rfc4514_string(),
            "Émetteur": cert.issuer.rfc4514_string() + " (auto-signé)",
            "Valide du": f"{cert.not_valid_before_utc:%Y-%m-%d %H:%M} UTC",
            "Valide jusqu'au": f"{cert.not_valid_after_utc:%Y-%m-%d %H:%M} UTC",
            "Numéro de série": format(cert.serial_number, "x"),
            "Algorithme": f"RSA-{self.public(name).key_size} / signature SHA-256",
            "Empreinte du certificat (SHA-256)": format_fingerprint(certificate_fingerprint(cert)),
            "Empreinte de la clé publique": public_key_fingerprint(self.public(name)),
            "Clé privée": "PEM PKCS#8 chiffré par mot de passe",
        }

    def private_key(self, name: str):  # -> RSAPrivateKey
        return load_private_key(identity_paths(name, self.keys_dir)["private"], self.passphrase)

    def public(self, name: str):  # -> RSAPublicKey
        return load_public_key(identity_paths(name, self.keys_dir)["public"])

    def cert(self, name: str):  # -> x509.Certificate
        return load_certificate(identity_paths(name, self.keys_dir)["cert"])

    def require(self, *names: str) -> None:
        missing = [n for n in names if not self.has_identity(n)]
        if missing:
            raise LabSecError("Clés manquantes : " + ", ".join(missing) + " (onglet « Clés »).")


# --------------------------------------------------------------------------- résultat fictif
COLUMNS = ["Catégorie", "Analyse", "Valeur", "Unité", "Référence", "Statut"]


def new_result() -> dict[str, Any]:
    return build_sample_result()


def result_rows(result: dict[str, Any]) -> list[dict[str, Any]]:
    """Aplatit les analyses en lignes de tableau."""
    rows = []
    for cat in result.get("analyses", []):
        for a in cat.get("resultats", []):
            rows.append(dict(zip(COLUMNS, [cat.get("categorie", ""), a.get("nom", ""), a.get("valeur"),
                                           a.get("unite", ""), a.get("valeurs_reference", ""), a.get("statut", "")])))
    return rows


def rows_to_result(base: dict[str, Any], rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Reconstruit le résultat à partir du tableau édité (ordre des catégories conservé)."""
    result = copy.deepcopy(base)
    originals = {(r["Catégorie"], r["Analyse"]): r["Valeur"] for r in result_rows(base)}
    categories: dict[str, list[dict[str, Any]]] = {}
    for row in rows:
        if not str(row.get("Analyse") or "").strip():
            continue
        value = _clean_value(row.get("Valeur"), originals.get((row.get("Catégorie"), row.get("Analyse"))))
        categories.setdefault(str(row.get("Catégorie") or "Autres"), []).append(
            {"nom": str(row["Analyse"]), "valeur": value, "unite": str(row.get("Unité") or ""),
             "valeurs_reference": str(row.get("Référence") or ""), "statut": str(row.get("Statut") or "")}
        )
    result["analyses"] = [{"categorie": c, "resultats": r} for c, r in categories.items()]
    return result


def _clean_value(value: Any, original: Any) -> Any:
    """Le tableau (pandas) renvoie des float numpy : on revient à des types JSON simples.

    Une valeur inchangée garde exactement son type d'origine (245 reste 245, pas 245.0),
    pour que le document — donc son empreinte — ne change pas sans vraie modification.
    """
    if hasattr(value, "item"):  # numpy -> Python
        value = value.item()
    if isinstance(value, float) and value != value:  # NaN (cellule vide)
        return None
    if isinstance(value, (int, float)) and isinstance(original, (int, float)) and float(value) == float(original):
        return original
    if isinstance(value, float) and value.is_integer():
        return int(value)
    return value


def document_bytes(result: dict[str, Any]) -> bytes:
    return serialize_result(result)


def glycemia(result: dict[str, Any]) -> tuple[str, Any, str]:
    for cat in result.get("analyses", []):
        for a in cat.get("resultats", []):
            if str(a.get("nom", "")).lower().startswith("glyc"):
                return a["nom"], a.get("valeur"), a.get("unite", "")
    raise LabSecError("Aucune analyse de glycémie dans le résultat.")


def with_glycemia(result: dict[str, Any], value: float) -> dict[str, Any]:
    forged = copy.deepcopy(result)
    for cat in forged.get("analyses", []):
        for a in cat.get("resultats", []):
            if str(a.get("nom", "")).lower().startswith("glyc"):
                a["valeur"] = value
                return forged
    raise LabSecError("Aucune analyse de glycémie dans le résultat.")


# --------------------------------------------------------------------------- labo : sceller
@dataclass
class SealOutcome:
    envelope: dict[str, Any]
    path: Path
    sha256: str
    wrapped_key_bytes: int
    nonce_hex: str
    ciphertext_bytes: int


def seal_document(ws: Workspace, document: bytes, filename: str = "resultat.json",
                  sender: str = "lab") -> SealOutcome:
    """Labo -> médecin. Délègue entièrement à envelope.seal()."""
    ws.require(sender, "medecin")
    digest = sha256_bytes(document)
    envelope = seal(document, filename, ws.private_key(sender), ws.cert(sender), ws.public("medecin"))
    name = Path(filename).stem + "_" + envelope["header"]["doc_id"][:8] + ".labsec"
    path = save_envelope(envelope, ws.out_dir / name)
    ws.audit.append("seal", {"doc_id": envelope["header"]["doc_id"], "file": filename,
                             "sender": sender, "envelope": path.name})
    return SealOutcome(
        envelope=envelope,
        path=path,
        sha256=digest,
        wrapped_key_bytes=len(base64.b64decode(envelope["wrapped_key"])),
        nonce_hex=base64.b64decode(envelope["nonce"]).hex(),
        ciphertext_bytes=len(base64.b64decode(envelope["ciphertext"])),
    )


# --------------------------------------------------------------------------- médecin : ouvrir
@dataclass
class OpenOutcome:
    verdict: Verdict
    opened: OpenedDocument | None = None
    header: dict[str, Any] | None = None


def parse_envelope_bytes(ws: Workspace, data: bytes, name: str = "import.labsec") -> dict[str, Any]:
    """Enregistre un fichier importé puis le relit avec envelope.load_envelope()."""
    path = ws.out_dir / ("import_" + Path(name).name)
    path.write_bytes(data)
    return load_envelope(path)


def open_document(ws: Workspace, envelope: dict[str, Any], *, trusted_lab: str = "lab",
                  recipient: str = "medecin", replay: bool = True, label: str = "") -> OpenOutcome:
    """Médecin : délègue entièrement à envelope.open_envelope() et traduit le résultat."""
    ws.require(trusted_lab, recipient)
    header = envelope.get("header") if isinstance(envelope.get("header"), dict) else None
    try:
        opened = open_envelope(envelope, ws.private_key(recipient), ws.cert(trusted_lab),
                               replay_db=ws.replay_db if replay else None)
    except SecurityError as exc:
        ws.audit.append("open_refused", {"envelope": label, "reason": type(exc).__name__})
        return OpenOutcome(verdict_from_exception(exc, with_steps=True), None, header)
    ws.audit.append("open", {"doc_id": opened.doc_id, "envelope": label, "sha256": opened.sha256, "result": "ok"})
    return OpenOutcome(
        success("Document authentique, intègre, destiné à ce médecin et reçu pour la première fois.",
                "Toutes les vérifications ont réussi", with_steps=True),
        opened,
        opened.header,
    )


# --------------------------------------------------------------------------- attaques simulées
@dataclass
class AttackResult:
    code: str
    title: str
    explanation: str
    before: dict[str, str]
    after: dict[str, str]
    checks: list[tuple[str, Verdict]]

    @property
    def blocked(self) -> bool:
        """L'attaque est bloquée si au moins un contrôle final la rejette."""
        return any(not v.ok for _, v in self.checks)


def _check(func, ok_reason: str, mechanism: str) -> Verdict:
    """Exécute un contrôle du package ; renvoie un verdict au lieu de lever une exception."""
    try:
        func()
    except SecurityError as exc:
        return verdict_from_exception(exc)
    return success(ok_reason, mechanism)


def _signed_files(ws: Workspace, result: dict[str, Any], code: str) -> tuple[Path, Path, Path]:
    """Le labo publie résultat + .sha256 + .sig (fonctions hashing / signing du package)."""
    folder = ws.attack_dir / code
    shutil.rmtree(folder, ignore_errors=True)
    folder.mkdir(parents=True)
    original = folder / "original" / "resultat.json"
    original.parent.mkdir()
    original.write_bytes(document_bytes(result))
    sha = write_sha256_file(original)
    sig = sign_file(ws.private_key("lab"), original)
    return original, sha, sig


def attack_t2(ws: Workspace, result: dict[str, Any]) -> AttackResult:
    """T2 : glycémie modifiée (1.02 -> 2.10) : empreinte différente ET signature invalide."""
    ws.require("lab")
    original, sha, sig = _signed_files(ws, result, "T2")
    name, value, unit = glycemia(result)
    new_value = 2.10 if value != 2.10 else 3.50
    forged = original.parent.parent / "falsifie" / "resultat.json"
    forged.parent.mkdir()
    forged.write_bytes(document_bytes(with_glycemia(result, new_value)))
    checks = [
        ("Empreinte SHA-256 (.sha256 du labo)",
         _check(lambda: verify_sha256_file(sha, forged), "Empreinte conforme.", "Empreinte SHA-256")),
        ("Signature RSA-PSS (.sig du labo)",
         _check(lambda: verify_file(ws.public("lab"), forged, sig), "Signature valide.", "Signature RSA-PSS")),
    ]
    ws.audit.append("attack_simulation", {"scenario": "T2", "blocked": any(not v.ok for _, v in checks)})
    return AttackResult(
        "T2", "Modification de la glycémie",
        "L'attaquant intercepte le fichier publié et remplace la valeur de glycémie.",
        {"Valeur": f"{name} = {value} {unit}", "SHA-256": sha256_file(original)},
        {"Valeur": f"{name} = {new_value:.2f} {unit}", "SHA-256": sha256_file(forged)},
        checks,
    )


def attack_t3(ws: Workspace, envelope: dict[str, Any]) -> AttackResult:
    """T3 : un octet du chiffré modifié -> le tag GCM le détecte."""
    tampered = copy.deepcopy(envelope)
    ct = bytearray(base64.b64decode(tampered["ciphertext"]))
    pos = len(ct) // 2
    before_byte = ct[pos]
    ct[pos] ^= 0x01
    tampered["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    outcome = open_document(ws, tampered, label="T3_altere.labsec")
    window = slice(max(0, pos - 6), pos + 7)
    return AttackResult(
        "T3", "Altération d'un octet du chiffré",
        f"Un seul bit de l'octet n°{pos} (sur {len(ct)}) est inversé dans l'enveloppe.",
        {"Octet": f"n°{pos} = {before_byte:#04x}",
         "Extrait (hex)": base64.b64decode(envelope["ciphertext"])[window].hex(" ")},
        {"Octet": f"n°{pos} = {ct[pos]:#04x}", "Extrait (hex)": bytes(ct)[window].hex(" ")},
        [("Ouverture par le médecin", outcome.verdict)],
    )


def attack_t4(ws: Workspace, result: dict[str, Any]) -> AttackResult:
    """T4 : un faux laboratoire (autre certificat) envoie un résultat au médecin."""
    ws.require("lab", "medecin")
    if not ws.has_identity(FAKE_LAB):
        ws.create_identity(FAKE_LAB)
    fake = seal_document(ws, document_bytes(with_glycemia(result, 2.10)), sender=FAKE_LAB)
    outcome = open_document(ws, fake.envelope, label="T4_faux_labo.labsec")
    return AttackResult(
        "T4", "Faux laboratoire",
        "Un attaquant crée son propre certificat « laboratoire » et envoie un faux résultat signé avec SA clé.",
        {"Émetteur de confiance": certificate_common_name(ws.cert("lab")),
         "Empreinte attendue": format_fingerprint(certificate_fingerprint(ws.cert("lab")))[:47] + "..."},
        {"Émetteur annoncé": fake.envelope["header"]["sender"]["name"],
         "Empreinte reçue": format_fingerprint(fake.envelope["header"]["sender"]["cert_fingerprint"])[:47] + "..."},
        [("Ouverture par le médecin", outcome.verdict)],
    )


def attack_t5(ws: Workspace, envelope: dict[str, Any]) -> AttackResult:
    """T5 : un tiers (autre clé privée) tente d'ouvrir l'enveloppe destinée au médecin."""
    ws.require("medecin")
    if not ws.has_identity(FAKE_LAB):
        ws.create_identity(FAKE_LAB)
    outcome = open_document(ws, envelope, recipient=FAKE_LAB, replay=False, label="T5_mauvaise_cle.labsec")
    return AttackResult(
        "T5", "Mauvaise clé privée du destinataire",
        "Un tiers intercepte l'enveloppe et tente de la déchiffrer avec SA propre clé privée.",
        {"Destinataire prévu": certificate_common_name(ws.cert("medecin")),
         "Empreinte de clé attendue": envelope["header"]["recipient"]["key_fingerprint"][:32] + "..."},
        {"Clé utilisée": certificate_common_name(ws.cert(FAKE_LAB)),
         "Empreinte de clé utilisée": public_key_fingerprint(ws.public(FAKE_LAB))[:32] + "..."},
        [("Ouverture par le tiers", outcome.verdict)],
    )


def attack_t6(ws: Workspace, result: dict[str, Any]) -> AttackResult:
    """T6 : fichier modifié ET .sha256 recalculé : le hash passe, la signature non."""
    ws.require("lab")
    original, _sha, sig = _signed_files(ws, result, "T6")
    forged = original.parent.parent / "falsifie" / "resultat.json"
    forged.parent.mkdir()
    forged.write_bytes(document_bytes(with_glycemia(result, 2.10)))
    forged_sha = write_sha256_file(forged)  # l'attaquant recalcule l'empreinte
    checks = [
        ("Empreinte SHA-256 (recalculée par l'attaquant)",
         _check(lambda: verify_sha256_file(forged_sha), "Empreinte « conforme »... car recalculée.", "Empreinte SHA-256")),
        ("Signature RSA-PSS (.sig du labo)",
         _check(lambda: verify_file(ws.public("lab"), forged, sig), "Signature valide.", "Signature RSA-PSS")),
    ]
    ws.audit.append("attack_simulation", {"scenario": "T6", "blocked": any(not v.ok for _, v in checks)})
    return AttackResult(
        "T6", "Fichier modifié + empreinte recalculée",
        "N'importe qui peut recalculer un SHA-256 : seul le détenteur de la clé privée peut signer.",
        {"Glycémie": f"{glycemia(result)[1]}", "SHA-256 publié": sha256_file(original)},
        {"Glycémie": "2.10", "SHA-256 recalculé": sha256_file(forged)},
        checks,
    )


def attack_t8(ws: Workspace, result: dict[str, Any]) -> AttackResult:
    """T8 : la même enveloppe valide est présentée deux fois."""
    sealed = seal_document(ws, document_bytes(result))
    first = open_document(ws, sealed.envelope, label=sealed.path.name)
    second = open_document(ws, sealed.envelope, label=sealed.path.name + " (rejeu)")
    doc_id = sealed.envelope["header"]["doc_id"]
    return AttackResult(
        "T8", "Rejeu d'une enveloppe valide",
        "L'attaquant a intercepté une enveloppe authentique et la renvoie plus tard.",
        {"Envoi": "1re réception", "doc_id": doc_id},
        {"Envoi": "2e réception (identique)", "doc_id": doc_id},
        [("1re ouverture", first.verdict), ("2e ouverture (rejeu)", second.verdict)],
    )


@dataclass
class Avalanche:
    original: str
    modified: str
    bits: int
    hex_chars: int
    positions: list[int]


def avalanche(document: bytes, old: bytes = b"1.02", new: bytes = b"1.03") -> Avalanche:
    """T7 : effet avalanche — 1 caractère changé, ~50 % des bits de l'empreinte changent."""
    modified = document.replace(old, new, 1) if old in document else document[:-1] + b" "
    a, b = sha256_bytes(document), sha256_bytes(modified)
    positions = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    return Avalanche(a, b, bit_difference(a, b), len(positions), positions)


# --------------------------------------------------------------------------- journal d'audit
def audit_entries(ws: Workspace) -> list[dict[str, Any]]:
    """Lit le journal pour l'affichage (tolérant : une ligne illisible est montrée telle quelle)."""
    if not ws.audit_path.exists():
        return []
    entries = []
    for line in ws.audit_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            e = json.loads(line)
            entries.append({
                "#": e.get("index"), "Horodatage (UTC)": e.get("timestamp"), "Opération": e.get("event"),
                "Détails": json.dumps(e.get("details", {}), ensure_ascii=False),
                "Hash précédent": str(e.get("prev_hash", ""))[:16] + "…", "Hash": str(e.get("hash", ""))[:16] + "…",
            })
        except json.JSONDecodeError:
            entries.append({"#": None, "Horodatage (UTC)": "", "Opération": "LIGNE ILLISIBLE", "Détails": line[:80],
                            "Hash précédent": "", "Hash": ""})
    return entries


def check_audit(ws: Workspace) -> Verdict:
    if not ws.audit_path.exists():
        raise LabSecError("Le journal est vide : effectuez d'abord une opération.")
    try:
        count = verify_audit_log(ws.audit_path)
    except SecurityError as exc:
        return verdict_from_exception(exc)
    return success(f"{count} entrée(s) : chaîne de hachage intacte.", "Chaînage par hash du journal d'audit")


def tamper_audit(ws: Workspace) -> str:
    """T9 : modifie une entrée du journal SANS recalculer son hash (simulation d'attaquant)."""
    if not ws.audit_path.exists():
        raise LabSecError("Le journal est vide : effectuez d'abord une opération.")
    lines = ws.audit_path.read_text(encoding="utf-8").splitlines()
    idx = next((i for i, ln in enumerate(lines) if '"open_refused"' in ln), len(lines) - 1)
    entry = json.loads(lines[idx])
    old_event = entry.get("event")
    entry["event"] = "open" if old_event == "open_refused" else "suppression_trace"
    entry["details"] = {"result": "ok"}
    lines[idx] = json.dumps(entry, ensure_ascii=False, sort_keys=True)
    ws.audit_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return f"Ligne {idx + 1} : « {old_event} » remplacé par « {entry['event']} » (hash non recalculé)."
