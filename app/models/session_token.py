"""Modèle SessionToken : jetons d'authentification opaques."""
from __future__ import annotations

import typing
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if typing.TYPE_CHECKING:
    from app.models.ssh_session import SSHSession
    from app.models.user import User


class SessionToken(Base, TimestampMixin):
    __tablename__ = "session_tokens"

    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(64), unique=True, index=True, nullable=False)
    ip_address: Mapped[str | None] = mapped_column(String(45), nullable=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    # État de révocation explicite : le logout DOIT positionner cette
    # colonne plutôt que de supprimer la ligne. Ça garde une trace de
    # "quand une session a été fermée volontairement" pour l'audit, et
    # ça évite la classe de bug où une comparaison ratée fait que rien
    # ne se passe silencieusement.
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)

    user: Mapped["User"] = relationship(back_populates="session_tokens")
    ssh_session: Mapped["SSHSession | None"] = relationship(
        back_populates="session_token", cascade="all, delete-orphan", uselist=False
    )