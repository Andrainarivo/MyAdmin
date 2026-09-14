"""Modèle User : le compte administrateur de cette instance MyAdmin.

Décision de conception : l'application vise un usage façon Webmin — un
administrateur système installe/déploie SA PROPRE instance pour gérer
SES serveurs. Pour l'instant, un seul compte est créé (lors du premier
démarrage), donc pas de distinction de rôle. La table garde une forme
prête à accueillir plusieurs comptes si le multi-utilisateurs revient
un jour (les FK vers users.id dans ManagedHost, CommandWhitelistRule et
AuditLog n'ont pas besoin de changer pour ça) — mais on ne code aucune
logique de rôle qu'on n'utilise pas encore.
"""
from __future__ import annotations

import typing

from sqlalchemy import Boolean, String
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TimestampMixin

if typing.TYPE_CHECKING:
    from app.models.session_token import SessionToken


class User(Base, TimestampMixin):
    __tablename__ = "users"

    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(50), unique=True, index=True, nullable=False)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True, nullable=False)
    password_hash: Mapped[str] = mapped_column(String(255), nullable=False)

    # Permet de verrouiller le compte (ex: procédure de récupération)
    # sans supprimer la ligne — et donc sans déclencher les SET NULL en
    # cascade sur les tables qui référencent cet utilisateur.
    is_active: Mapped[bool] = mapped_column(Boolean, default=True, nullable=False)

    session_tokens: Mapped[list["SessionToken"]] = relationship(
        back_populates="user", cascade="all, delete-orphan"
    )

    def __repr__(self) -> str:
        return f"<User id={self.id} username={self.username!r}>"