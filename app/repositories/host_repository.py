"""Accès aux données pour ManagedHost."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.managed_host import ManagedHost


class HostRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_active_by_id(self, host_id: int) -> ManagedHost | None:
        """Utilisée par la connexion SSH : un hôte inactif est traité
        exactement comme un hôte inexistant, pas de cas particulier."""
        stmt = select(ManagedHost).where(
            ManagedHost.id == host_id, ManagedHost.is_active.is_(True)
        )
        return self.db.execute(stmt).scalar_one_or_none()

    def list_active(self) -> list[ManagedHost]:
        stmt = select(ManagedHost).where(ManagedHost.is_active.is_(True))
        return list(self.db.execute(stmt).scalars())

    def create(self, host: ManagedHost) -> ManagedHost:
        self.db.add(host)
        self.db.flush()
        return host