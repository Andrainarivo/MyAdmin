"""Exécution d'une commande SSH avec un timeout réel et borné.

Ne gère plus d'envoi de mot de passe sudo interactif : sous l'identité de
service unique (voir connection.py), il n'y a plus d'utilisateur humain
pour fournir ce mot de passe à la volée. Le compte de service doit avoir
un accès sudo sans mot de passe (NOPASSWD), idéalement restreint aux
commandes exactes de la whitelist dans /etc/sudoers — une couche de
défense supplémentaire, indépendante de notre whitelist applicative.
C'est un pré-requis de déploiement à documenter, pas de la logique
applicative.
"""
from __future__ import annotations

import time
from dataclasses import dataclass

import paramiko

from app.core.config import get_settings


class SSHCommandTimeoutError(Exception):
    """La commande n'a pas rendu la main dans le délai imparti."""


@dataclass(frozen=True)
class CommandResult:
    stdout: str
    stderr: str
    exit_status: int

    @property
    def succeeded(self) -> bool:
        return self.exit_status == 0


def run_command(
    client: paramiko.SSHClient, command: str, *, timeout_seconds: int | None = None
) -> CommandResult:
    """Exécute `command` sur la connexion déjà ouverte `client`.

    `command` doit déjà avoir été validé contre la whitelist AVANT
    d'arriver ici (voir services/ssh/whitelist.py, prochaine étape) —
    cette fonction ne fait aucune vérification de sécurité, uniquement de
    l'exécution.
    """
    timeout_seconds = timeout_seconds or get_settings().ssh_command_timeout_seconds
    use_pty = "sudo" in command

    # PAGER=cat / SYSTEMD_PAGER='' évite qu'une commande comme `journalctl`
    # ouvre un pager interactif qui bloquerait indéfiniment sans terminal
    # réel pour y répondre.
    stdin, stdout, stderr = client.exec_command(
        f"export PAGER=cat SYSTEMD_PAGER='' TERM=dumb; {command}",
        get_pty=use_pty,
    )

    # Plus aucune entrée à envoyer (pas de mot de passe sudo) : fermer
    # explicitement stdin évite qu'une commande qui en attendrait une
    # reste bloquée indéfiniment.
    stdin.channel.shutdown_write()

    return _read_until_done(stdout.channel, timeout_seconds)


def _read_until_done(channel: paramiko.Channel, timeout_seconds: int) -> CommandResult:
    """Lit stdout/stderr jusqu'à la fin de la commande OU jusqu'au délai —
    un délai ABSOLU, calculé une seule fois, jamais recalculé en cours de
    route.

    Correction directe du bug d'origine : `exec_timeout = start_time + 60`
    (un instant) était comparé à `time.time() - start_time` (une durée),
    donc quasiment jamais vraie — un `time.monotonic()` est utilisé ici
    plutôt que `time.time()`, insensible à un ajustement de l'horloge
    système en cours d'exécution.
    """
    deadline = time.monotonic() + timeout_seconds
    channel.setblocking(0)

    stdout_chunks: list[bytes] = []
    stderr_chunks: list[bytes] = []

    while True:
        got_data = False
        if channel.recv_ready():
            stdout_chunks.append(channel.recv(4096))
            got_data = True
        if channel.recv_stderr_ready():
            stderr_chunks.append(channel.recv_stderr(4096))
            got_data = True

        if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
            break

        if time.monotonic() > deadline:
            channel.close()
            raise SSHCommandTimeoutError(
                f"Commande interrompue après {timeout_seconds}s sans résultat."
            )

        if not got_data:
            time.sleep(0.05)

    exit_status = channel.recv_exit_status()
    return CommandResult(
        stdout=b"".join(stdout_chunks).decode(errors="replace"),
        stderr=b"".join(stderr_chunks).decode(errors="replace"),
        exit_status=exit_status,
    )