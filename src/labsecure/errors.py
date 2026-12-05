"""Exceptions de labsecure : une exception par type d'échec.

Hiérarchie :
    LabSecError                 erreur générique (fichier, mot de passe...)  -> code de sortie 1
    └── SecurityError           échec d'un contrôle de sécurité              -> code de sortie 2
        ├── IntegrityError      empreinte différente, tag GCM invalide, journal falsifié
        ├── SignatureError      signature numérique invalide
        ├── DecryptionError     clé du destinataire incorrecte
        ├── TrustError          certificat non reconnu / expiré / empreinte inattendue
        └── ReplayError         document déjà reçu (rejeu)
"""

from __future__ import annotations


class LabSecError(Exception):
    """Erreur générique (configuration, fichier manquant, mauvais mot de passe...)."""


class SecurityError(LabSecError):
    """Un contrôle de sécurité a échoué : le document doit être rejeté."""


class IntegrityError(SecurityError):
    """Les données ont été modifiées (empreinte, tag GCM, enveloppe, journal)."""


class SignatureError(SecurityError):
    """La signature numérique ne correspond pas au document ou à la clé."""


class DecryptionError(SecurityError):
    """Impossible de déchiffrer : ce n'est pas la bonne clé privée du destinataire."""


class TrustError(SecurityError):
    """Le certificat de l'émetteur n'est pas celui auquel on fait confiance."""


class ReplayError(SecurityError):
    """Le document (doc_id) a déjà été reçu : tentative de rejeu."""
