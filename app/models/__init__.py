"""Regroupe tous les modèles.

Deux raisons d'importer tout ici :
1. Les relations SQLAlchemy déclarées en chaînes ("User", "SessionToken"...)
   ne se résolvent que si toutes les classes ont été chargées au moins
   une fois dans le même registre — ce module garantit que c'est le cas.
2. Alembic (autogénération de migrations) doit voir toutes les tables ;
   il suffit d'importer `app.models` pour ça.
"""
from app.models.audit_log import AuditAction, AuditLog
from app.models.managed_host import ManagedHost, OSFamily
from app.models.session_token import SessionToken
from app.models.ssh_session import SSHSession
from app.models.user import User
from app.models.whitelist_rule import CommandWhitelistRule

__all__ = [
    "AuditAction",
    "AuditLog",
    "ManagedHost",
    "OSFamily",
    "SessionToken",
    "SSHSession",
    "User",
    "CommandWhitelistRule",
]