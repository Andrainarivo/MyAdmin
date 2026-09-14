"""Orchestrateur du cycle de vie d'une session SSH.

Seule pièce du projet qui assemble connection.py, executor.py,
whitelist.py et les repositories concernés. Les routes ne parlent
jamais directement à ces modules — toujours via cette classe.
"""
from __future__ import annotations

from app.models.audit_log import AuditAction
from app.models.session_token import SessionToken
from app.models.ssh_session import SSHSession
from app.models.user import User
from app.repositories.host_repository import HostRepository
from app.repositories.ssh_session_repository import SSHSessionRepository
from app.repositories.whitelist_repository import WhitelistRepository
from app.services.audit_service import AuditService
from app.services.ssh import connection, executor, whitelist


class HostNotFoundError(Exception):
    """L'hôte demandé n'existe pas ou n'est pas actif."""


class CommandRejectedError(Exception):
    """La commande ne correspond à aucune règle de la whitelist."""


class NoActiveSSHSessionError(Exception):
    """Pas de session SSH ouverte pour ce token de session."""


class SSHOrchestrator:
    def __init__(
        self,
        host_repo: HostRepository,
        ssh_session_repo: SSHSessionRepository,
        whitelist_repo: WhitelistRepository,
        audit_service: AuditService,
    ):
        self.host_repo = host_repo
        self.ssh_session_repo = ssh_session_repo
        self.whitelist_repo = whitelist_repo
        self.audit_service = audit_service

    def connect(self, session_token: SessionToken, host_id: int, actor: User) -> SSHSession:
        host = self.host_repo.get_active_by_id(host_id)
        if host is None:
            raise HostNotFoundError(f"Hôte {host_id} introuvable ou inactif.")

        # Vérifie que l'hôte est réellement joignable AVANT d'enregistrer
        # la session — pas de SSHSession "ouverte" en base pour une
        # connexion qui a en fait échoué.
        with connection.open_connection(host):
            pass

        ssh_session = self.ssh_session_repo.create(
            SSHSession(
                session_token_id=session_token.id,
                host_id=host.id,
                expires_at=session_token.expires_at,
            )
        )
        self.audit_service.record(
            action=AuditAction.SSH_CONNECT, actor=actor, status="success", host_id=host.id
        )
        return ssh_session

    def execute_command(
        self, session_token: SessionToken, command: str, actor: User
    ) -> executor.CommandResult:
        ssh_session = self.ssh_session_repo.get_by_session_token_id(session_token.id)
        if ssh_session is None:
            raise NoActiveSSHSessionError(
                "Aucune session SSH ouverte — appeler /ssh/connect d'abord."
            )

        host = self.host_repo.get_active_by_id(ssh_session.host_id)
        if host is None:
            raise HostNotFoundError("L'hôte associé à cette session n'existe plus ou a été désactivé.")

        if not whitelist.is_command_whitelisted(command, host.os_type, self.whitelist_repo):
            self.audit_service.record(
                action=AuditAction.COMMAND_REJECTED,
                actor=actor,
                status="rejected",
                host_id=host.id,
                command=command,
            )
            raise CommandRejectedError("Commande non autorisée par la whitelist.")

        with connection.open_connection(host) as client:
            result = executor.run_command(client, command)

        self.audit_service.record(
            action=AuditAction.COMMAND_SUCCESS if result.succeeded else AuditAction.COMMAND_FAILURE,
            actor=actor,
            status="success" if result.succeeded else "failure",
            host_id=host.id,
            command=command,
            output_preview=result.stdout or result.stderr,
        )
        return result

    def disconnect(self, session_token: SessionToken, actor: User) -> None:
        ssh_session = self.ssh_session_repo.get_by_session_token_id(session_token.id)
        if ssh_session is None:
            return
        host_id = ssh_session.host_id
        self.ssh_session_repo.delete(ssh_session)
        self.audit_service.record(
            action=AuditAction.SSH_DISCONNECT, actor=actor, status="success", host_id=host_id
        )