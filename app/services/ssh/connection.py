"""Ouverture de connexions SSH avec l'identité de service unique de MyAdmin.

Une seule paire de clés pour toute l'application (SSH_PRIVATE_KEY_PATH /
SSH_PRIVATE_KEY_PASSPHRASE, voir core/config.py) — c'est elle qui doit
être déployée dans le authorized_keys de `remote_username` sur chaque
ManagedHost. Aucun mot de passe, aucune clé fournie par l'utilisateur :
décision de conception validée plus tôt dans le projet.
"""
from __future__ import annotations

from collections.abc import Generator
from contextlib import contextmanager

import paramiko

from app.core.config import get_settings
from app.models.managed_host import ManagedHost


class SSHConnectionError(Exception):
    """Échec de connexion : hôte injoignable, clé d'hôte non reconnue ou
    ne correspondant pas, authentification refusée..."""


@contextmanager
def open_connection(host: ManagedHost) -> Generator[paramiko.SSHClient]:
    """Ouvre une connexion SSH vers `host` avec l'identité de service, la
    referme automatiquement à la sortie du bloc `with`.

    Vérification de la clé d'hôte STRICTE : toute connexion dont la clé
    n'est pas déjà dans SSH_KNOWN_HOSTS_PATH est rejetée (RejectPolicy).
    Ajouter automatiquement une clé inconnue — comportement d'AutoAddPolicy,
    que l'on trouve dans beaucoup d'exemples paramiko en ligne — annule la
    protection contre l'interception (MITM) que ce fichier est censé
    apporter. Un hôte n'a un accès effectif qu'une fois sa clé
    explicitement approuvée et ajoutée à ce fichier (procédure côté
    enregistrement d'un ManagedHost, à traiter plus tard).
    """
    settings = get_settings()
    client = paramiko.SSHClient()

    if settings.ssh_known_hosts_path.exists():
        client.load_host_keys(str(settings.ssh_known_hosts_path))
    # Si le fichier n'existe pas encore : aucune clé connue, donc
    # RejectPolicy refusera tout — échec sécurisé (fail closed), jamais un
    # accès qui passerait par défaut faute de fichier.

    client.set_missing_host_key_policy(paramiko.RejectPolicy())

    try:
        client.connect(
            hostname=host.hostname,
            port=host.port,
            username=host.remote_username,
            key_filename=str(settings.ssh_private_key_path),
            passphrase=settings.ssh_private_key_passphrase,
            look_for_keys=False,
            allow_agent=False,
            timeout=10,
            banner_timeout=10,
            auth_timeout=10,
        )
    except paramiko.BadHostKeyException as exc:
        client.close()
        raise SSHConnectionError(
            f"La clé présentée par {host.hostname} ne correspond pas à celle "
            "enregistrée dans known_hosts — connexion refusée (possible usurpation)."
        ) from exc
    except paramiko.AuthenticationException as exc:
        client.close()
        raise SSHConnectionError(
            f"Authentification refusée par {host.hostname} : vérifier que la clé de "
            f"service est déployée pour l'utilisateur {host.remote_username!r}."
        ) from exc
    except paramiko.SSHException as exc:
        client.close()
        raise SSHConnectionError(
            f"Connexion SSH refusée vers {host.hostname}:{host.port} — {exc}"
        ) from exc
    except OSError as exc:
        client.close()
        raise SSHConnectionError(
            f"Hôte {host.hostname}:{host.port} injoignable — {exc}"
        ) from exc

    try:
        yield client
    finally:
        client.close()