import logging
import logging.config
import os

# Création du dossier logs s'il n'existe pas
LOG_DIR = "logs"
if not os.path.exists(LOG_DIR):
    os.makedirs(LOG_DIR)

LOG_FILE_PATH = os.path.join(LOG_DIR, "myadmin.log")

LOGGING_CONFIG = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "standard": {
            "format": "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
        },
    },
    "handlers": {
        # Handler 1 : L'affichage dans le terminal
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "standard",
            "level": "INFO",
            "stream": "ext://sys.stdout",
        },
        # Handler 2 : L'écriture dans le fichier avec rotation automatique (évite que le fichier pèse plus de 5 Mo)
        "file": {
            "class": "logging.handlers.RotatingFileHandler",
            "formatter": "standard",
            "level": "INFO",
            "filename": LOG_FILE_PATH,
            "maxBytes": 5 * 1024 * 1024,  # 5 Mo par fichier
            "backupCount": 3,             # Conserve les 3 derniers fichiers de logs
            "encoding": "utf8",
        },
    },
    "loggers": {
        # Config globale (root logger) : s'applique à Uvicorn, Paramiko, etc.
        "": {
            "handlers": ["console", "file"],
            "level": "INFO",
        },
        # logger spécifique pour l'audit
        "audit_logger": {
            "handlers": ["console", "file"],
            "level": "INFO",
            "propagate": False, # Évite de doublonner le log avec le root logger
        },
    },
}

def setup_logging():
    logging.config.dictConfig(LOGGING_CONFIG)