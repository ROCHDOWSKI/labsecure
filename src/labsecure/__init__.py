"""labsecure — protection des résultats de laboratoire (projet pédagogique ISTMT).

Le laboratoire envoie un résultat d'analyses (FICTIF) à un médecin :
  * empreinte SHA-256 du document ;
  * signature numérique RSA-PSS (clé privée du laboratoire) ;
  * chiffrement AES-256-GCM, clé AES enveloppée en RSA-OAEP pour le médecin ;
  * anti-rejeu et journal d'audit chaîné par hash.
"""

__version__ = "1.0.0"
