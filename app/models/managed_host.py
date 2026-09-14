"""Modèle ManagedHost : hôtes explicitement autorisés pour les connexions SSH.

Décision de conception validée : aucune connexion SSH n'est possible
vers un hôte absent de cette table (whitelist stricte, pas de mode
"n'importe quel hostname joignable").
"""
from __future__ import annotations

import enum
import typing

from sqlalchemy import Boolean, Enum, ForeignKey, Integer, String, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if typing.TYPE_CHECKING:
    from app.models.ssh_session import SSHSession
    from app.models.user import User


class OSFamily(str, enum.Enum):
    """Famille de système d'exploitation, au sens du champ ID_LIKE de
    /etc/os-release — pas la distribution exacte. Une seule entrée par
    famille suffit à couvrir tous ses dérivés, au lieu de dupliquer les
    règles de whitelist pour chaque distribution.

    DEBIAN couvre Debian, Ubuntu, Mint, Raspberry Pi OS, Pop!_OS...
    RHEL   couvre RHEL, CentOS, Rocky Linux, AlmaLinux, Fedora...
    WINDOWS n'a pas d'équivalent ID_LIKE (pas de notion Linux ici),
            conservé comme catégorie à part.

    En pratique : `ID_LIKE` si présent dans /etc/os-release, sinon `ID`
    (Debian et RHEL eux-mêmes n'ont pas de ID_LIKE — ce sont les racines
    de leur famille).
    """

    DEBIAN = "debian"
    RHEL = "rhel"
    WINDOWS = "windows"


class ManagedHost(Base, TimestampMixin):
    __tablename__ = "managed_hosts"
    __table_args__ = (UniqueConstraint("hostname", "port", name="uq_managed_hosts_hostname_port"),)

    id: Mapped[int] = mapped_column(primary_key=True)
    hostname: Mapped[str] = mapped_column(String(255), nullable=False)
    port: Mapped[int] = mapped_column(Integer, default=22, nullable=False)
    id_like: Mapped[OSFamily] = mapped_column(Enum(OSFamily), nullable=False)
    label: Mapped[str | None] = mapped_column(String(100), nullable=True)

    # Compte système sur lequel l'identité de service SSH de MyAdmin se
    # connecte pour cet hôte (ex: "myadmin-svc"). Fixe par hôte, défini
    # par l'admin qui l'enregistre — jamais saisi par l'utilisateur final.
    remote_username: Mapped[str] = mapped_column(String(100), nullable=False)

    # Désactiver plutôt que supprimer : un hôte retiré du parc reste
    # visible dans l'historique (AuditLog, SSHSession passées) sans
    # pouvoir être re-ciblé par une nouvelle connexion.
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    creator: Mapped["User | None"] = relationship()
    ssh_sessions: Mapped[list["SSHSession"]] = relationship(back_populates="host")