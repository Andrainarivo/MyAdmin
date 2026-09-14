"""Modèle AuditLog : journal d'audit des actions sensibles.

Ne dépend jamais du cycle de vie d'un compte utilisateur ou d'un hôte :
la suppression d'un User ou d'un ManagedHost met la clé étrangère à
NULL (SET NULL, jamais CASCADE) et `actor_username_snapshot` conserve
le nom pour que la ligne reste lisible après coup.

C'est la correction directe du problème identifié : dans le code
actuel, `ondelete="CASCADE"` sur cette relation permettait à un compte
supprimé (par lui-même ou un autre admin) d'effacer son propre
historique de commandes.
"""
from __future__ import annotations

import enum
import typing

from sqlalchemy import Enum, ForeignKey, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if typing.TYPE_CHECKING:
    from app.models.managed_host import ManagedHost
    from app.models.user import User


class AuditAction(str, enum.Enum):
    LOGIN = "login"
    LOGOUT = "logout"
    SSH_CONNECT = "ssh_connect"
    SSH_DISCONNECT = "ssh_disconnect"
    COMMAND_SUCCESS = "command_success"
    COMMAND_REJECTED = "command_rejected"
    COMMAND_FAILURE = "command_failure"


class AuditLog(Base, TimestampMixin):
    __tablename__ = "audit_logs"

    id: Mapped[int] = mapped_column(primary_key=True)

    actor_user_id: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    actor_username_snapshot: Mapped[str] = mapped_column(String(50), nullable=False)

    host_id: Mapped[int | None] = mapped_column(
        ForeignKey("managed_hosts.id", ondelete="SET NULL"), nullable=True
    )

    action: Mapped[AuditAction] = mapped_column(Enum(AuditAction), nullable=False)
    command: Mapped[str | None] = mapped_column(String(500), nullable=True)
    status: Mapped[str] = mapped_column(String(20), nullable=False)
    output_preview: Mapped[str | None] = mapped_column(Text, nullable=True)

    actor: Mapped["User | None"] = relationship()
    host: Mapped["ManagedHost | None"] = relationship()