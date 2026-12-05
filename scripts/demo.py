"""Démonstration de bout en bout pour la soutenance (T1 à T9), sans interaction.

    python scripts/demo.py            # tout s'enchaîne
    python scripts/demo.py --pause    # attend « Entrée » entre chaque scénario (présentation orale)

Tout se passe dans out/demo/ (recréé à chaque lancement). Le mot de passe des clés est
tiré au hasard en mémoire pour la démo : aucun secret n'est écrit en dur.
Code de sortie : 0 si tous les scénarios donnent le résultat attendu.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import secrets
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))  # fonctionne même sans « pip install »

from labsecure import cli  # noqa: E402
from labsecure.cli import EXIT_OK, EXIT_SECURITY, bold, green, red, yellow  # noqa: E402
from labsecure.hashing import bit_difference, sha256_bytes, sha256_file  # noqa: E402
from labsecure.keys import PASSPHRASE_ENV, certificate_fingerprint, load_certificate  # noqa: E402
from labsecure.signing import openssl_verify_command  # noqa: E402

WORK = ROOT / "out" / "demo"
KEYS = WORK / "keys"
AUDIT = WORK / "logs" / "audit.jsonl"
REPLAY = WORK / "logs" / "replay_db.json"
RESULTS: list[tuple[str, str, bool]] = []
PAUSE = False


# --------------------------------------------------------------------------- affichage
def banner(code: str, title: str, explanation: str) -> None:
    if PAUSE and RESULTS:
        input(yellow("\n  [Entrée] scénario suivant..."))
    print("\n" + bold("=" * 78))
    print(bold(f" {code} — {title}"))
    print(bold("=" * 78))
    print(yellow(f" {explanation}\n"))


def rel(p: Path) -> str:
    try:
        return str(p.relative_to(WORK)).replace("\\", "/")
    except ValueError:
        return str(p)


def labsec(*args: object, expect: int) -> bool:
    """Affiche puis exécute une commande labsec ; compare le code de sortie à l'attendu."""
    parts = [rel(a) if isinstance(a, Path) else str(a) for a in args]
    shown = " ".join(f'"{p}"' if " " in p else p for p in parts)
    print(bold(f"$ labsec {shown}"))
    code = cli.main([str(a) for a in args])
    good = code == expect
    verdict = green("conforme") if good else red("NON CONFORME")
    print(f"  -> code de sortie {code} (attendu {expect}) : {verdict}")
    return good


def record(code: str, label: str, good: bool) -> None:
    RESULTS.append((code, label, good))


def audit_opts() -> list[object]:
    return ["--audit", AUDIT]


def open_cmd(envelope: Path, key: str = "medecin", cert: str = "lab") -> list[object]:
    return [
        "open", envelope,
        "--recipient-key", KEYS / f"{key}_private.pem",
        "--lab-cert", KEYS / f"{cert}_cert.pem",
        "--replay-db", REPLAY,
        "-d", WORK / "recu",
        *audit_opts(),
    ]


# --------------------------------------------------------------------------- préparation
def setup() -> Path:
    banner("PRÉPARATION", "Identités et document fictif",
           "Le labo et le médecin ont chacun une paire RSA-3072 (clé privée chiffrée) et un certificat.\n"
           " Un « autre labo » et un « autre médecin » servent à simuler des erreurs ou attaques.")
    shutil.rmtree(WORK, ignore_errors=True)
    WORK.mkdir(parents=True)
    os.environ[PASSPHRASE_ENV] = secrets.token_urlsafe(18)  # mot de passe aléatoire, en mémoire
    print(yellow(f"  (mot de passe des clés : aléatoire, via la variable {PASSPHRASE_ENV})\n"))
    ok = True
    for name, cn in [("lab", None), ("medecin", None),
                     ("autre_labo", "Laboratoire FICTIF Concurrent"), ("autre_medecin", "Dr Autre FICTIF")]:
        extra = ["--cn", cn] if cn else []
        ok &= labsec("keygen", "--name", name, "--dir", KEYS, *extra, expect=EXIT_OK)
    doc = WORK / "resultat.json"
    ok &= labsec("sample", "-o", doc, expect=EXIT_OK)
    data = json.loads(doc.read_text(encoding="utf-8"))
    gly = data["analyses"][0]["resultats"][0]
    print(f"  Extrait : {gly['nom']} = {gly['valeur']} {gly['unite']} (réf. {gly['valeurs_reference']})")
    if not ok:
        raise SystemExit(red("Préparation impossible."))
    return doc


# --------------------------------------------------------------------------- scénarios
def t1(doc: Path) -> Path:
    banner("T1", "Cas nominal : labo -> médecin",
           "seal = SHA-256 + signature RSA-PSS + AES-256-GCM + clé AES chiffrée RSA-OAEP pour le médecin.")
    env = WORK / "out" / "resultat.labsec"
    good = labsec("seal", doc, "--sender-key", KEYS / "lab_private.pem", "--sender-cert", KEYS / "lab_cert.pem",
                  "--recipient", KEYS / "medecin_public.pem", "-o", env, *audit_opts(), expect=EXIT_OK)
    header = json.loads(env.read_text(encoding="utf-8"))["header"]
    print(yellow("  En-tête en clair (authentifié) :"), json.dumps(header, ensure_ascii=False)[:150] + "...")
    print(yellow("  Le contenu chiffré ne contient pas « Glycemie » : ")
          + str("Glycemie" not in env.read_text(encoding="utf-8")))
    good &= labsec(*open_cmd(env), expect=EXIT_OK)
    same = (WORK / "recu" / "resultat.json").read_bytes() == doc.read_bytes()
    print(f"  Document reçu identique à l'original : {green('oui') if same else red('non')}")
    record("T1", "Cas nominal seal -> open -> VALIDE", good and same)
    return env


def t2(doc: Path) -> Path:
    banner("T2", "Modification d'une valeur (glycémie 1.02 -> 2.10)",
           "Le labo publie le fichier + .sha256 + .sig ; un attaquant modifie la glycémie.")
    good = labsec("hash", doc, "--write", expect=EXIT_OK)
    good &= labsec("sign", doc, "--key", KEYS / "lab_private.pem", *audit_opts(), expect=EXIT_OK)

    attack = WORK / "attaque"
    attack.mkdir(exist_ok=True)
    forged = attack / "resultat.json"
    forged.write_bytes(doc.read_bytes().replace(b"1.02", b"2.10"))
    shutil.copy(doc.with_name("resultat.json.sha256"), attack)
    shutil.copy(doc.with_name("resultat.json.sig"), attack)
    print(red("  ATTAQUE : \"valeur\": 1.02  ->  \"valeur\": 2.10  (patient rendu « diabétique »)"))
    print(f"  SHA-256 original : {sha256_file(doc)}")
    print(f"  SHA-256 modifié  : {sha256_file(forged)}")

    good &= labsec("hash", "--check", attack / "resultat.json.sha256", expect=EXIT_SECURITY)
    good &= labsec("verify-sig", forged, "--cert", KEYS / "lab_cert.pem", *audit_opts(), expect=EXIT_SECURITY)
    record("T2", "Valeur modifiée -> empreinte différente + signature invalide", good)
    return forged


def t3(env: Path) -> None:
    banner("T3", "Un octet du chiffré modifié",
           "AES-GCM calcule un tag d'authentification : le moindre bit changé est détecté.")
    data = json.loads(env.read_text(encoding="utf-8"))
    ct = bytearray(base64.b64decode(data["ciphertext"]))
    pos = len(ct) // 2
    print(red(f"  ATTAQUE : octet n°{pos} du chiffré : {ct[pos]:#04x} -> {ct[pos] ^ 1:#04x}"))
    ct[pos] ^= 0x01
    data["ciphertext"] = base64.b64encode(bytes(ct)).decode()
    altered = WORK / "out" / "altere.labsec"
    altered.write_text(json.dumps(data, indent=2), encoding="utf-8")
    record("T3", "Octet du chiffré modifié -> rejet (tag GCM)", labsec(*open_cmd(altered), expect=EXIT_SECURITY))


def fresh_envelope(doc: Path, name: str) -> Path:
    env = WORK / "out" / f"{name}.labsec"
    labsec("seal", doc, "--sender-key", KEYS / "lab_private.pem", "--sender-cert", KEYS / "lab_cert.pem",
           "--recipient", KEYS / "medecin_public.pem", "-o", env, *audit_opts(), expect=EXIT_OK)
    return env


def t4(doc: Path) -> None:
    banner("T4", "Vérification avec le certificat d'un AUTRE laboratoire",
           "Le médecin ne fait confiance qu'au certificat (et à l'empreinte) de SON laboratoire.")
    env = fresh_envelope(doc, "envoi2")
    good = labsec(*open_cmd(env, cert="autre_labo"), expect=EXIT_SECURITY)
    fp = certificate_fingerprint(load_certificate(KEYS / "lab_cert.pem"))
    print(yellow("  Épinglage : on peut aussi exiger l'empreinte exacte du certificat (--cert-fp)."))
    good &= labsec("verify-sig", doc, "--cert", KEYS / "lab_cert.pem", "--cert-fp", "00" * 32,
                   "--no-audit", expect=EXIT_SECURITY)
    good &= labsec("verify-sig", doc, "--cert", KEYS / "lab_cert.pem", "--cert-fp", fp,
                   "--no-audit", expect=EXIT_OK)
    record("T4", "Certificat d'un autre labo -> rejet", good)


def t5(doc: Path) -> None:
    banner("T5", "Mauvaise clé privée du destinataire",
           "La clé AES a été chiffrée pour la clé publique du médecin : une autre clé privée ne peut pas l'ouvrir.")
    env = fresh_envelope(doc, "envoi3")
    record("T5", "Mauvaise clé destinataire -> échec déchiffrement",
           labsec(*open_cmd(env, key="autre_medecin"), expect=EXIT_SECURITY))


def t6(forged: Path) -> None:
    banner("T6", "L'attaquant modifie le fichier ET recalcule le .sha256",
           "Un hash seul ne prouve rien : n'importe qui peut le recalculer. Seule la signature le peut.")
    print(red("  ATTAQUE : recalcul de l'empreinte du fichier falsifié"))
    good = labsec("hash", forged, "--write", expect=EXIT_OK)
    good &= labsec("hash", "--check", forged.with_name("resultat.json.sha256"), expect=EXIT_OK)
    print(yellow("  -> Le hash dit « OK »... mais la signature du labo ne correspond plus :"))
    good &= labsec("verify-sig", forged, "--cert", KEYS / "lab_cert.pem", *audit_opts(), expect=EXIT_SECURITY)
    record("T6", "Hash recalculé -> hash OK mais signature invalide", good)


def t7(doc: Path) -> None:
    banner("T7", "Effet avalanche de SHA-256",
           "Un seul caractère change (1.02 -> 1.03) : environ la moitié des 256 bits de l'empreinte changent.")
    a = doc.read_bytes()
    b = a.replace(b"1.02", b"1.03")
    ha, hb = sha256_bytes(a), sha256_bytes(b)
    marks = "".join("^" if x != y else " " for x, y in zip(ha, hb))
    print(f"  1.02 : {ha}")
    print(f"  1.03 : {hb}")
    print(f"         {red(marks)}")
    bits = bit_difference(ha, hb)
    hexdiff = sum(x != y for x, y in zip(ha, hb))
    print(f"  Bits différents : {bits}/256 ({bits / 2.56:.1f} %) — caractères hex différents : {hexdiff}/64")
    good = 80 <= bits <= 176
    print(f"  -> {green('conforme') if good else red('NON CONFORME')} (attendu : environ 50 %)")
    record("T7", "Effet avalanche (1 caractère -> ~50 % des bits)", good)


def t8(env: Path) -> None:
    banner("T8", "Rejeu du même document",
           "L'enveloppe de T1 est renvoyée telle quelle (valide !) : le doc_id est déjà dans la base anti-rejeu.")
    print(red("  ATTAQUE : renvoi de l'enveloppe T1 interceptée"))
    record("T8", "Rejeu -> rejeté", labsec(*open_cmd(env), expect=EXIT_SECURITY))


def t9() -> None:
    banner("T9", "Falsification du journal d'audit",
           "Chaque entrée contient le hash de la précédente : modifier une ligne casse la chaîne.")
    good = labsec("audit-verify", AUDIT, expect=EXIT_OK)
    lines = AUDIT.read_text(encoding="utf-8").splitlines()
    idx = next(i for i, ln in enumerate(lines) if '"open_refused"' in ln)
    entry = json.loads(lines[idx])
    print(red(f"  ATTAQUE : ligne {idx + 1} « open_refused » ({entry['details'].get('reason')}) "
              "maquillée en « open » réussi pour effacer la trace"))
    entry["event"] = "open"
    entry["details"] = {"result": "ok"}
    lines[idx] = json.dumps(entry, ensure_ascii=False, sort_keys=True)
    AUDIT.write_text("\n".join(lines) + "\n", encoding="utf-8")
    good &= labsec("audit-verify", AUDIT, expect=EXIT_SECURITY)
    record("T9", "Journal modifié -> falsification détectée", good)


def bonus_openssl(doc: Path) -> None:
    banner("BONUS", "Vérification indépendante avec OpenSSL",
           "La signature .sig est brute (RSA-PSS, SHA-256, sel 32 octets) : un outil standard la vérifie.")
    if shutil.which("openssl") is None:
        print(yellow("  OpenSSL non installé : étape ignorée."))
        return
    cmd = openssl_verify_command(KEYS / "lab_public.pem", doc.with_name("resultat.json.sig"), doc)
    print(bold("$ " + " ".join(rel(Path(c)) if os.sep in c or "/" in c else c for c in cmd)))
    res = subprocess.run(cmd, capture_output=True, text=True)
    out = (res.stdout + res.stderr).strip()
    print("  " + (green(out) if res.returncode == 0 else red(out)))
    record("BONUS", "OpenSSL vérifie la signature du labo", res.returncode == 0 and "Verified OK" in out)


def summary() -> int:
    print("\n" + bold("=" * 78))
    print(bold(" BILAN"))
    print(bold("=" * 78))
    for code, label, good in RESULTS:
        mark = green("[OK]  ") if good else red("[ÉCHEC]")
        print(f" {mark} {code:<6} {label}")
    passed = sum(g for *_, g in RESULTS)
    total = len(RESULTS)
    color = green if passed == total else red
    print(bold(color(f"\n {passed}/{total} scénarios conformes.")))
    print(f" Fichiers produits : {WORK}")
    return 0 if passed == total else 1


def main() -> int:
    global PAUSE
    parser = argparse.ArgumentParser(description="Démo labsecure T1 à T9")
    parser.add_argument("--pause", action="store_true", help="attendre Entrée entre les scénarios")
    PAUSE = parser.parse_args().pause
    cli._setup_console()

    doc = setup()
    env = t1(doc)
    forged = t2(doc)
    t3(env)
    t4(doc)
    t5(doc)
    t6(forged)
    t7(doc)
    t8(env)
    t9()
    bonus_openssl(doc)
    return summary()


if __name__ == "__main__":
    sys.exit(main())
