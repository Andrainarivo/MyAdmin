"""Modèle CommandWhitelistRule : commandes autorisées par type d'OS,
gérées par les admins sans redéploiement.

Le modèle reste volontairement "bête" : il ne valide pas le contenu de
`pattern`. Cette validation (interdire les métacaractères shell
dangereux dans un groupe capturant, par exemple) est une responsabilité
de la couche service — c'est elle qui décide ce qu'est un pattern sûr,
pas la couche de persistance.
"""
from __future__ import annotations

import typing

from sqlalchemy import Boolean, Enum, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin
from app.models.managed_host import OSFamily

if typing.TYPE_CHECKING:
    from app.models.user import User


class CommandWhitelistRule(Base, TimestampMixin):
    __tablename__ = "command_whitelist_rules"

    id: Mapped[int] = mapped_column(primary_key=True)
    os_type: Mapped[OSFamily] = mapped_column(Enum(OSFamily), nullable=False)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    pattern: Mapped[str] = mapped_column(String(255), nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)
    created_by: Mapped[int | None] = mapped_column(
        ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )

    creator: Mapped["User | None"] = relationship()