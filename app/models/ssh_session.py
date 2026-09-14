"""Modèle SSHSession : session SSH active, liée à un SessionToken (1:0..1)
et à un ManagedHost.

os_type n'est PAS dupliqué ici : il vit uniquement sur ManagedHost, pour
éviter qu'une session et son hôte se désynchronisent sur ce champ.
"""
from __future__ import annotations

import typing
from datetime import datetime

from sqlalchemy import DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if typing.TYPE_CHECKING:
    from app.models.managed_host import ManagedHost
    from app.models.session_token import SessionToken


class SSHSession(Base, TimestampMixin):
    __tablename__ = "ssh_sessions"

    id: Mapped[int] = mapped_column(primary_key=True)
    session_token_id: Mapped[int] = mapped_column(
        ForeignKey("session_tokens.id", ondelete="CASCADE"), unique=True, nullable=False
    )
    # RESTRICT : on ne peut pas désactiver/supprimer un hôte tant qu'une
    # session SSH active pointe encore dessus.
    host_id: Mapped[int] = mapped_column(
        ForeignKey("managed_hosts.id", ondelete="RESTRICT"), nullable=False
    )
    target_user: Mapped[str] = mapped_column(String(100), nullable=False)
    encrypted_secret: Mapped[str] = mapped_column(String(500), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False)

    session_token: Mapped["SessionToken"] = relationship(back_populates="ssh_session")
    host: Mapped["ManagedHost"] = relationship(back_populates="ssh_sessions")