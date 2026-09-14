"""Service de gestion des hôtes gérés (ManagedHost)."""
from __future__ import annotations

from sqlalchemy.exc import IntegrityError

from app.models.managed_host import ManagedHost, OSFamily
from app.models.user import User
from app.repositories.host_repository import HostRepository


class HostAlreadyRegisteredError(Exception):
    """Un hôte avec ce couple (hostname, port) est déjà enregistré."""


class HostService:
    def __init__(self, host_repo: HostRepository):
        self.host_repo = host_repo

    def register_host(
        self,
        *,
        hostname: str,
        port: int,
        os_type: OSFamily,
        remote_username: str,
        label: str | None,
        created_by: User,
    ) -> ManagedHost:
        host = ManagedHost(
            hostname=hostname,
            port=port,
            id_like=os_type,
            remote_username=remote_username,
            label=label,
            created_by=created_by.id,
        )
        try:
            return self.host_repo.create(host)
        except IntegrityError as exc:
            raise HostAlreadyRegisteredError(
                f"{hostname}:{port} est déjà enregistré."
            ) from exc

    def list_hosts(self) -> list[ManagedHost]:
        return self.host_repo.list_active()