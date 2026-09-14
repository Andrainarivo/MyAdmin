"""Accès aux données pour CommandWhitelistRule."""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.managed_host import OSFamily
from app.models.whitelist_rule import CommandWhitelistRule


class WhitelistRepository:
    def __init__(self, db: Session):
        self.db = db

    def list_active_for_os(self, os_type: OSFamily) -> list[CommandWhitelistRule]:
        stmt = select(CommandWhitelistRule).where(
            CommandWhitelistRule.os_type == os_type,
            CommandWhitelistRule.is_active.is_(True),
        )
        return list(self.db.execute(stmt).scalars())

    def create(self, rule: CommandWhitelistRule) -> CommandWhitelistRule:
        self.db.add(rule)
        self.db.flush()
        return rule