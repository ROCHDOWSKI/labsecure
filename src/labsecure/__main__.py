"""Permet `python -m labsecure ...` (équivalent à la commande `labsec`)."""

import sys

from .cli import main

sys.exit(main())
