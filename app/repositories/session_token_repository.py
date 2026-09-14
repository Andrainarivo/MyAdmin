"""Accès aux données pour SessionToken."""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.session_token import SessionToken


class SessionTokenRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, token: SessionToken) -> SessionToken:
        self.db.add(token)
        self.db.flush()
        return token

    def get_valid_by_hash(self, token_hash: str) -> SessionToken | None:
        """Un token valide n'est ni expiré, ni révoqué.

        Le hash doit TOUJOURS être calculé par l'appelant (via
        core.security.hash_token) avant d'arriver ici — cette méthode ne
        compare jamais un token en clair à token_hash.
        """
        stmt = select(SessionToken).where(
            SessionToken.token_hash == token_hash,
            SessionToken.revoked_at.is_(None),
            SessionToken.expires_at > datetime.utcnow(),
        )
        return self.db.execute(stmt).scalar_one_or_none()

    def revoke_by_hash(self, token_hash: str) -> bool:
        """Marque le token comme révoqué (logout). Renvoie False si le
        hash ne correspond à aucun token — au lieu d'échouer en silence
        comme le faisait la comparaison bugguée du code actuel.
        """
        token = self.db.execute(
            select(SessionToken).where(SessionToken.token_hash == token_hash)
        ).scalar_one_or_none()
        if token is None:
            return False
        token.revoked_at = datetime.utcnow()
        self.db.flush()
        return True