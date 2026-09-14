"""Accès aux données pour User.

Aucune logique métier ici : pas de hashing de mot de passe, pas de
vérification — ça vit dans services/auth_service.py. Ce fichier ne fait
que des requêtes.
"""
from __future__ import annotations

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.user import User


class UserRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, user_id: int) -> User | None:
        return self.db.get(User, user_id)

    def get_by_username(self, username: str) -> User | None:
        stmt = select(User).where(User.username == username)
        return self.db.execute(stmt).scalar_one_or_none()

    def get_by_email(self, email: str) -> User | None:
        stmt = select(User).where(User.email == email)
        return self.db.execute(stmt).scalar_one_or_none()

    def count(self) -> int:
        """Utilisée pour l'amorçage : tant qu'elle renvoie 0, la création
        du compte admin unique reste autorisée."""
        stmt = select(func.count()).select_from(User)
        return self.db.execute(stmt).scalar_one()

    def create(self, user: User) -> User:
        self.db.add(user)
        self.db.flush()
        return user