"""Configuration du logging technique de l'application.

Important : ceci configure les logs de DIAGNOSTIC (erreurs, requêtes,
démarrage...), pas le journal d'AUDIT métier. Le journal d'audit
(AuditLog) est écrit en base de données via services/audit_service.py
et ne doit jamais dépendre de la rotation de ces fichiers — un fichier
de log tourné, c'est de l'audit perdu.
"""
from __future__ import annotations

import logging
import logging.handlers
import sys
from pathlib import Path

LOG_DIR = Path("logs")


def configure_logging(env: str) -> None:
    LOG_DIR.mkdir(exist_ok=True)

    root = logging.getLogger()
    root.setLevel(logging.INFO if env == "production" else logging.DEBUG)
    root.handlers.clear()

    formatter = logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")

    console_handler = logging.StreamHandler(sys.stdout)
    console_handler.setFormatter(formatter)
    root.addHandler(console_handler)

    file_handler = logging.handlers.RotatingFileHandler(
        LOG_DIR / "app.log", maxBytes=10_000_000, backupCount=5
    )
    file_handler.setFormatter(formatter)
    root.addHandler(file_handler)

    # Paramiko est très bavard en DEBUG (handshake, échanges de clés...) ;
    # on le limite à WARNING même en développement pour garder des logs lisibles.
    logging.getLogger("paramiko").setLevel(logging.WARNING)