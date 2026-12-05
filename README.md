# labsecure — Protection des résultats de laboratoire

**Projet 2 — Cybersécurité (ISTMT).** Prototype : un laboratoire envoie un résultat d'analyses
à un médecin en garantissant **confidentialité**, **intégrité**, **authenticité**,
**non-rejeu** et **traçabilité**.

> ⚠️ **Données 100 % fictives, environnement simulé.** Aucun patient, laboratoire ou médecin réel.
> Projet pédagogique : ne pas utiliser en production médicale.

| Besoin | Mécanisme |
|---|---|
| Chiffrement | AES-256-GCM (nonce aléatoire 96 bits, en-tête en AAD) |
| Échange de clé | Clé AES chiffrée avec la clé publique du médecin, RSA-OAEP-SHA256 (chiffrement hybride) |
| Empreinte | SHA-256 par blocs, comparaison à temps constant, fichier `.sha256` compatible `sha256sum` |
| Signature | RSA-3072, PSS + SHA-256, `.sig` brut vérifiable avec OpenSSL |
| Identité | Certificat X.509 auto-signé du laboratoire + épinglage de son empreinte |
| Anti-rejeu | Base locale des `doc_id` déjà reçus |
| Traçabilité | Journal d'audit JSONL chaîné par hash |

Dépendance d'exécution unique : `cryptography` (PyCA), avec `hashlib` de la bibliothèque standard. Python 3.10+.
Options : `[ui]` = interface graphique NiceGUI + terminal enrichi Rich ; `[dev]` = pytest.

---

## 1. Installation

### Windows (PowerShell)

```powershell
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -e ".[dev,ui]"     # ou ".[dev]" sans interface graphique
labsec --help
```

> Si PowerShell refuse l'activation : `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.
> Derrière un proxy ou un antivirus qui intercepte HTTPS (erreur `CERTIFICATE_VERIFY_FAILED`) :
> exportez les certificats racines de Windows dans un fichier PEM, puis passez-le à pip avec
> `pip install --cert racines.pem ...`. Ne désactivez pas la vérification TLS.

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[dev,ui]"     # ou ".[dev]" sans interface graphique
labsec --help
```

Sans installation, on peut aussi lancer `python -m labsecure ...` avec `src` dans le `PYTHONPATH`.

---

## 2. Démarrage rapide

```bash
# Mot de passe des clés privées (sinon il est demandé de façon masquée)
export LABSEC_PASSPHRASE='choisissez-un-mot-de-passe-long'      # Linux
$env:LABSEC_PASSPHRASE = 'choisissez-un-mot-de-passe-long'      # Windows PowerShell

labsec keygen --name lab          # côté laboratoire
labsec keygen --name medecin      # côté médecin
labsec sample                     # -> out/resultat.json (fictif)
labsec seal out/resultat.json     # LABO : -> out/resultat.labsec
labsec open out/resultat.labsec   # MÉDECIN : -> out/recu/resultat.json  => VALIDE
labsec audit-verify               # journal logs/audit.jsonl intègre ?
```

### Démo de soutenance (T1 → T9, sans interaction)

```bash
python scripts/demo.py            # environ 10 secondes, résultat dans out/demo/
python scripts/demo.py --pause    # attend « Entrée » entre chaque scénario (présentation orale)
```

### Tests

```bash
python -m pytest            # unitaires + scénarios T1..T9 + OpenSSL + sha256sum + interface
```

Avec `rich` installé, la CLI et la démo affichent des panneaux colorés, des spinners et un
tableau-bilan final. `LABSEC_PLAIN=1` force l'affichage texte simple, qui est aussi celui utilisé sans `rich`.

---

## 3. Interface graphique (NiceGUI)

```bash
python -m pip install -e ".[ui]"
python app/main.py                      # ouvre http://localhost:8080
```

Direction visuelle « moniteur de paillasse » : le parcours du résultat est tracé comme un signal
d'oscilloscope. Une seule page, de haut en bas :

1. **Session** (en haut à droite) : saisissez un **mot de passe de démonstration** (8 caractères minimum).
   Il chiffre les clés privées et reste **en mémoire** : il n'est jamais écrit sur disque ni en dur.
2. **Transmission du résultat** : le bouton « Transmettre le résultat » génère les clés RSA-3072 au besoin,
   puis allume une à une les étapes **Fichier → SHA-256 → Signature → Chiffrement → Transfert → Vérification**,
   chacune avec sa valeur (empreinte, taille, durée mesurée). Les 7 contrôles du médecin s'affichent dessous.
   « Vérifier une enveloppe reçue » importe un `.labsec` (produit par exemple par la ligne de commande).
3. **Verdict plein écran** : bouclier vert **INTÈGRE & AUTHENTIQUE**, ou alerte rouge **DOCUMENT ALTÉRÉ**
   (ou ÉMETTEUR NON FIABLE, REJEU DÉTECTÉ, DÉCHIFFREMENT IMPOSSIBLE) avec la raison exacte et le mécanisme.
4. **Mode attaque** : T2 à T8, avec l'avant et l'après côte à côte et le contrôle qui bloque l'attaque ;
   les caractères différents des deux SHA-256 sont surlignés (T2, T6, et T7 pour l'effet avalanche).
5. **Journal d'audit** en timeline : vérification de la chaîne de hash et falsification d'une ligne (T9).

**Conception :** l'interface ne contient **aucune cryptographie**. `app/main.py` n'affiche que des
résultats. `app/services.py` appelle uniquement les fonctions du package (`seal`, `open_envelope`, `sign_file`,
`verify_file`, `verify_sha256_file`, `verify_audit_log`…) et traduit chaque exception en verdict. Chaque
session travaille dans un dossier temporaire, supprimé par « Réinitialiser » ou à la fermeture de l'onglet.
Toutes les erreurs s'affichent en message clair, jamais en traceback. Les données importées sont échappées
avant tout affichage HTML. La page est responsive, respecte `prefers-reduced-motion` et les contrastes AA.

| Transmission | Verdict plein écran |
|---|---|
| ![Transmission](docs/01_transmission.png) | ![Verdict VALIDE](docs/02_verdict_valide.png) |
| **Attaque T2 : glycémie modifiée** | **T7 : effet avalanche** |
| ![Attaque T2](docs/04_attaque_t2.png) | ![Effet avalanche](docs/05_avalanche_t7.png) |

Pour régénérer les captures (outil de développement, utilise Microsoft Edge) :
`pip install playwright`, puis l'application lancée, `python scripts/capture_screenshots.py`.

---

## 4. Commandes

Codes de sortie : **0** = OK, **2** = échec de sécurité (altération, signature, confiance,
déchiffrement, rejeu, journal falsifié), **1** = autre erreur (fichier absent, mauvais mot de passe, usage).
Les résultats s'affichent en couleur : **VALIDE** en vert, **MODIFIÉ / INVALIDE / NON FIABLE / REJEU** en rouge.

| Commande | Rôle | Exemple |
|---|---|---|
| `sample` | Génère un résultat d'analyses FICTIF (JSON) | `labsec sample -o out/resultat.json` |
| `keygen` | Clé RSA-3072 (PEM **chiffré**), clé publique et certificat X.509 auto-signé | `labsec keygen --name lab [--dir keys] [--cn "..."] [--days 365] [--force]` |
| `hash` | Calcule, écrit ou vérifie une empreinte SHA-256 | `labsec hash f.json --write` · `labsec hash --check f.json.sha256` |
| `sign` | Signe un fichier (RSA-PSS) et produit un `.sig` brut | `labsec sign f.json --key keys/lab_private.pem` |
| `verify-sig` | Vérifie un `.sig` avec un certificat ou une clé publique | `labsec verify-sig f.json --cert keys/lab_cert.pem [--cert-fp EMPREINTE] [--show-openssl]` |
| `seal` | **Labo → médecin** : empreinte, signature, chiffrement, enveloppe `.labsec` | `labsec seal f.json --sender-key ... --sender-cert ... --recipient keys/medecin_public.pem -o out/f.labsec` |
| `open` | **Médecin** : contrôle de confiance, déchiffrement, empreinte, signature, anti-rejeu | `labsec open out/f.labsec --recipient-key ... --lab-cert keys/lab_cert.pem [--cert-fp ...] [--replay-db logs/replay_db.json] [-d out/recu]` |
| `audit-verify` | Vérifie le chaînage du journal d'audit | `labsec audit-verify logs/audit.jsonl` |

Options communes à `sign`, `verify-sig`, `seal` et `open` : `--audit CHEMIN` (défaut `logs/audit.jsonl`) ou `--no-audit`.

### Vérifier une signature avec OpenSSL (outil indépendant)

```bash
openssl dgst -sha256 -sigopt rsa_padding_mode:pss -sigopt rsa_pss_saltlen:32 \
    -sigopt rsa_mgf1_md:sha256 -verify keys/lab_public.pem \
    -signature out/resultat.json.sig out/resultat.json
# -> Verified OK

# Si l'on ne dispose que du certificat, on en extrait d'abord la clé publique :
openssl x509 -in keys/lab_cert.pem -pubkey -noout -out lab_pub.pem
# Afficher l'empreinte SHA-256 du certificat (à comparer avec celle annoncée par le labo) :
openssl x509 -in keys/lab_cert.pem -noout -fingerprint -sha256
```

Ces commandes sont testées automatiquement dans `tests/test_signing.py`.
`sha256sum -c out/resultat.json.sha256` est testé dans `tests/test_hashing.py`.

---

## 5. Schéma du flux

```
 LABORATOIRE (émetteur)                                         MÉDECIN (destinataire)
 ─────────────────────                                          ──────────────────────
 resultat.json (FICTIF)
      │
      ├─► SHA-256 ───────────────► empreinte H
      │
      │   en-tête = {doc_id UUID, horodatage UTC, nom du fichier,
      │              algorithmes, empreinte du certificat du labo,
      │              empreinte de la clé publique du médecin}
      │
      ├─► signature S = RSA-PSS-SHA256( clé privée labo,
      │                   JSON_canonique({en-tête, H}) )
      │
      │   contenu = {document, H, S}           ◄── sign-then-encrypt
      │
      ├─► K = clé AES-256 aléatoire ; N = nonce 96 bits
      ├─► C = AES-256-GCM(K, N, contenu, AAD = en-tête)
      └─► K' = RSA-OAEP-SHA256(clé publique médecin, K)

            resultat.labsec = { en-tête (en clair), K', N, C }
                     │
                     │  canal non sûr (e-mail, clé USB, réseau...)
                     ▼
                                     1. Confiance : certificat du labo valide, épinglé (--cert-fp),
                                        et égal à celui annoncé dans l'en-tête    sinon TrustError
                                     2. Destinataire : K = RSA-OAEP⁻¹(clé privée médecin, K')
                                                                                  sinon DecryptionError
                                     3. AES-GCM⁻¹ : le tag authentifie C et l'en-tête
                                                                                  sinon IntegrityError
                                     4. SHA-256(document) == H (temps constant)   sinon IntegrityError
                                     5. RSA-PSS : vérification de S sur {en-tête, H} avec le certificat
                                                                                  sinon SignatureError
                                     6. doc_id jamais reçu (base anti-rejeu)      sinon ReplayError
                                     7. Journal d'audit chaîné ; document écrit ⇒ VALIDE
```

### Format `.labsec` (JSON)

```json
{
  "format": "labsec-envelope", "version": 1,
  "header": {
    "doc_id": "8b062bc6-…", "created_at": "2026-12-05T22:41:27Z", "filename": "resultat.json",
    "algorithms": {"chiffrement": "AES-256-GCM", "echange_cle": "RSA-OAEP-SHA256",
                   "empreinte": "SHA-256", "signature": "RSA-PSS-SHA256"},
    "sender": {"name": "Laboratoire FICTIF BioCarthage - Tunis", "cert_fingerprint": "53b856…"},
    "recipient": {"key_fingerprint": "d52820…"}
  },
  "wrapped_key": "<base64 : clé AES chiffrée RSA-OAEP>",
  "nonce": "<base64 : 12 octets>",
  "ciphertext": "<base64 : AES-GCM({document, sha256, signature}) + tag>"
}
```

### Architecture du code

```
src/labsecure/
  errors.py      IntegrityError, SignatureError, DecryptionError, TrustError, ReplayError
  hashing.py     SHA-256 par blocs, compare_digest, fichiers .sha256
  keys.py        RSA-3072, PEM chiffré, mot de passe (env/getpass), X.509, empreintes
  signing.py     RSA-PSS-SHA256, .sig brut, commande OpenSSL équivalente
  encryption.py  AES-256-GCM + AAD, enveloppement RSA-OAEP
  envelope.py    seal/open, en-tête canonique, ReplayDB (anti-rejeu)
  audit.py       journal JSONL chaîné par hash
  sample.py      résultat d'analyses fictif
  cli.py         commande `labsec` (argparse)
  console.py     affichage terminal : Rich si installé, sinon texte ANSI
app/
  main.py           interface graphique NiceGUI (affichage uniquement) : python app/main.py
  services.py       couche de service sans crypto : appels au package -> verdicts
  theme.css         thème « moniteur de paillasse »
tests/           pytest : un fichier par module + test_scenarios.py (T1..T9) + test_cli.py
                 + test_app_services.py + test_nicegui_app.py (simulation utilisateur, parcours complet)
scripts/demo.py  démonstration de bout en bout (Rich)
scripts/capture_screenshots.py  régénère docs/*.png
```

---

## 6. Scénarios de test (T1 → T9)

| # | Scénario | Résultat attendu | Mécanisme qui protège |
|---|---|---|---|
| T1 | Cas nominal seal → open | **VALIDE**, document identique | Toute la chaîne |
| T2 | Glycémie 1.02 → 2.10 | Empreinte différente **et** signature invalide | SHA-256 + RSA-PSS |
| T3 | Un octet du chiffré modifié | Rejet (`IntegrityError`, tag GCM) | AES-GCM |
| T4 | Certificat d'un autre laboratoire | Rejet (`TrustError`) | Épinglage du certificat |
| T5 | Mauvaise clé privée du destinataire | Échec du déchiffrement (`DecryptionError`) | RSA-OAEP |
| T6 | Fichier modifié **et** `.sha256` recalculé | Hash « OK » mais signature **invalide** | La signature, pas le hash |
| T7 | Un caractère changé | Environ 50 % des bits de l'empreinte changent (effet avalanche) | SHA-256 |
| T8 | Rejeu de la même enveloppe | Rejet (`ReplayError`) | Base des `doc_id` |
| T9 | Ligne du journal d'audit modifiée | Falsification détectée | Chaînage par hash |

---

## 7. Menaces → mécanismes → garanties

| Menace | Mécanisme | Garantie obtenue |
|---|---|---|
| Lecture du résultat en transit (écoute, e-mail intercepté, clé USB perdue) | AES-256-GCM ; clé AES chiffrée en RSA-OAEP pour le seul médecin | **Confidentialité** |
| Modification d'une valeur (accidentelle ou malveillante) | SHA-256 + signature RSA-PSS ; tag GCM | **Intégrité** |
| Attaquant qui modifie **et** recalcule le hash (T6) | Signature avec la clé privée du labo, que l'attaquant n'a pas | **Intégrité forte** |
| Usurpation du laboratoire (faux résultat) | Signature + certificat X.509 dont l'empreinte est épinglée | **Authenticité** de l'origine |
| Substitution de clé publique (faux certificat) | Vérification de l'empreinte du certificat, transmise par un canal sûr | **Confiance** dans l'émetteur |
| Modification de l'en-tête (nom, doc_id, algorithmes) | En-tête passé en AAD dans GCM **et** couvert par la signature ; liste d'algorithmes figée | Intégrité de l'en-tête, pas de rétrogradation |
| Renvoi d'un ancien résultat valide | `doc_id` UUID + base anti-rejeu ; doc_id signé | **Fraîcheur / non-rejeu** |
| Envoi au mauvais destinataire | Empreinte de la clé du destinataire dans l'en-tête ; RSA-OAEP | Seul le destinataire prévu peut lire |
| Le labo nie avoir émis le résultat | Signature avec sa clé privée (lui seul la possède) | **Non-répudiation** (limitée, voir §8) |
| Effacement des traces d'une attaque | Journal d'audit chaîné par hash + `audit-verify` | **Traçabilité / détection** |
| Vol du fichier de clé privée | PEM PKCS#8 chiffré par mot de passe, droits 0600, jamais en dur | Protection au repos des clés |
| Mesure du temps de comparaison | `hmac.compare_digest` | Pas de fuite par canal temporel |
| Nom de fichier piégé (`../../x`) | Seul le nom de base est conservé (`safe_filename`) | Pas d'écriture hors du dossier |

---

## 8. Garanties et limites

### Ce qui est garanti (si les clés privées restent secrètes)
- Seul le détenteur de la clé privée du médecin peut lire le résultat.
- Toute modification du document, du chiffré ou de l'en-tête est détectée.
- Le résultat provient bien du détenteur de la clé privée du laboratoire épinglé.
- Une même enveloppe n'est acceptée qu'une fois par le poste qui tient la base anti-rejeu.
- Une modification du journal d'audit est détectée.

### Limites (à présenter honnêtement)

1. **Gestion des clés.** Toute la sécurité repose sur le secret des clés privées. Un poste compromis
   (malware, keylogger capturant le mot de passe) annule les garanties. Ici les clés sont dans des
   fichiers chiffrés par mot de passe. En production, on utiliserait un HSM, une carte à puce ou un
   TPM, une politique de mot de passe et une rotation des clés.
2. **Confiance dans la clé publique / PKI.** Le certificat est **auto-signé** : il ne prouve rien
   par lui-même. La confiance vient de l'**empreinte**, transmise hors bande (téléphone, en main propre).
   Si le médecin accepte un faux certificat, l'attaquant peut signer à la place du labo.
   En réel : PKI avec autorité de certification (par exemple une AC de santé nationale), chaînes de
   certificats et validation de l'usage des clés.
3. **Révocation non gérée.** Si la clé du labo est volée, rien ne prévient le médecin : il faudrait
   des CRL ou OCSP, ainsi qu'un horodatage de confiance (RFC 3161) pour savoir si une signature est
   antérieure au vol. La date `created_at` est déclarée par l'émetteur, elle n'est pas certifiée.
4. **Données après déchiffrement.** Une fois ouvert, le document est en clair sur le disque du médecin :
   copie, capture d'écran, fuite. La cryptographie protège le transport, pas l'usage. Il faut y ajouter
   le chiffrement du disque, le contrôle d'accès, l'effacement et la sensibilisation.
5. **Disponibilité non couverte.** Rien n'empêche un attaquant de supprimer ou bloquer l'enveloppe,
   ni de saturer le service (déni de service). Il faut des sauvegardes, une redondance et des
   accusés de réception.
6. **Anti-rejeu local.** La base des `doc_id` est propre à un poste. Elle ne fonctionne pas si le
   médecin change de poste ou si la base est effacée. On pourrait ajouter une fenêtre de validité
   sur `created_at`.
7. **Journal d'audit.** Le chaînage détecte une modification, une insertion, une suppression ou une
   réorganisation au milieu. Il **ne détecte pas** la troncature des dernières lignes, ni une
   réécriture complète par quelqu'un qui contrôle le poste. Il faut ancrer régulièrement le dernier
   hash ailleurs (serveur distant, journal WORM, signature du journal).
8. **Non-répudiation partielle.** Elle suppose que la clé n'a pas fuité et qu'un horodatage de
   confiance existe. Un certificat auto-signé a peu de valeur juridique (cf. eIDAS ou signature
   qualifiée).
9. **Métadonnées visibles.** L'en-tête (nom du fichier, date, identités par empreinte) est en clair.
   Il est authentifié, mais pas confidentiel.
10. **Post-quantique.** RSA (signature et OAEP) serait cassé par un ordinateur quantique suffisant
    (algorithme de Shor). La menace « récolter maintenant, déchiffrer plus tard » concerne les données
    médicales, qui restent sensibles des décennies. Il faudra migrer vers les standards NIST :
    **ML-KEM** (FIPS 203) pour l'échange de clé et **ML-DSA** (FIPS 204) ou **SLH-DSA** (FIPS 205)
    pour la signature, idéalement en mode hybride classique + post-quantique. AES-256 et SHA-256
    restent considérés comme robustes (Grover ne fait que diviser la sécurité par deux).

### Recommandations pour un déploiement réel
- PKI de santé avec AC reconnue, révocation (OCSP) et horodatage qualifié (RFC 3161).
- Clés privées en HSM ou carte à puce ; authentification forte du personnel (MFA).
- Messagerie de santé sécurisée ou TLS mutuel pour le transport, en plus de la protection du document.
- Journal d'audit centralisé, horodaté et ancré à l'extérieur (WORM / SIEM).
- Chiffrement du poste du médecin, gestion des droits d'accès, durée de conservation.
- Conformité réglementaire : loi organique tunisienne n° 2004-63 sur la protection des données
  personnelles, recommandations INPDP, et, par analogie, RGPD et HDS.
- Plan de migration post-quantique (crypto-agilité : le champ `algorithms` et la `version` de
  l'enveloppe sont prévus pour cela).

---

## 9. Choix techniques expliqués (pour l'oral)

- **Pourquoi hybride ?** RSA est lent et ne chiffre que quelques centaines d'octets. AES chiffre vite
  n'importe quelle taille. On chiffre donc les données en AES et seulement la clé AES en RSA.
- **Pourquoi GCM ?** C'est un mode *authentifié* : il chiffre **et** détecte toute modification (tag de 128 bits).
  Le nonce de 96 bits doit être unique pour une même clé ; ici la clé elle-même est neuve à chaque envoi.
- **Pourquoi PSS et OAEP ?** Ce sont les paddings RSA modernes et prouvés sûrs. PKCS#1 v1.5 est
  historiquement vulnérable (attaque de Bleichenbacher pour le chiffrement).
- **Pourquoi signer puis chiffrer ?** La signature est cachée dans le chiffré : un observateur ne voit
  ni le contenu ni la signature. La signature couvre aussi l'en-tête, ce qui la lie au `doc_id` et au destinataire.
- **Pourquoi un hash ne suffit pas (T6) ?** N'importe qui peut recalculer un SHA-256. Seule une signature
  (clé privée) ou un MAC (clé secrète partagée) prouve l'origine.
- **Pourquoi `compare_digest` ?** Une comparaison classique s'arrête au premier octet différent. Le temps
  de réponse renseigne alors l'attaquant sur la position de la différence.
