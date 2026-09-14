"""Accès aux données pour AuditLog.

Écriture uniquement (append-only) : aucune méthode de suppression ou de
mise à jour n'est exposée ici, volontairement. Si un jour il en faut
une, ce doit être une décision explicite et documentée, pas un effet de
bord d'une méthode générique.
"""
from __future__ import annotations

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


class AuditRepository:
    def __init__(self, db: Session):
        self.db = db

    def create(self, entry: AuditLog) -> AuditLog:
        self.db.add(entry)
        self.db.flush()
        return entry