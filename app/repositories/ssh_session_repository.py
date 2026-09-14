"""Accès aux données pour SSHSession."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.ssh_session import SSHSession


class SSHSessionRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_session_token_id(self, session_token_id: int) -> SSHSession | None:
        stmt = select(SSHSession).where(SSHSession.session_token_id == session_token_id)
        return self.db.execute(stmt).scalar_one_or_none()

    def create(self, ssh_session: SSHSession) -> SSHSession:
        self.db.add(ssh_session)
        self.db.flush()
        return ssh_session

    def delete(self, ssh_session: SSHSession) -> None:
        self.db.delete(ssh_session)
        self.db.flush()