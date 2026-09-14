"""Service d'audit.

Point d'entrée UNIQUE pour écrire une ligne AuditLog. Centraliser ça ici
évite que chaque service (auth, ssh...) reconstruise un AuditLog à la
main et oublie, par exemple, de renseigner actor_username_snapshot —
c'était dispersé dans les routes du code d'origine, sans garantie de
cohérence entre les différents points d'écriture.
"""
from __future__ import annotations

from app.models.audit_log import AuditAction, AuditLog
from app.models.user import User
from app.repositories.audit_repository import AuditRepository

# Une sortie de commande peut être volumineuse (ex: un `cat` malencontreux
# sur un gros fichier malgré la whitelist) ; on la tronque avant stockage
# pour ne pas laisser la table d'audit grossir sans limite.
_MAX_OUTPUT_PREVIEW_LENGTH = 2000


class AuditService:
    def __init__(self, audit_repo: AuditRepository):
        self.audit_repo = audit_repo

    def record(
        self,
        *,
        action: AuditAction,
        actor: User,
        status: str,
        host_id: int | None = None,
        command: str | None = None,
        output_preview: str | None = None,
    ) -> AuditLog:
        """`actor` est un objet User complet (pas juste un id) : impossible
        d'écrire une ligne d'audit sans connaître le username à figer dans
        actor_username_snapshot — la cohérence est garantie par la
        signature de la méthode, pas par une convention qu'on espère que
        chaque appelant respecte."""
        entry = AuditLog(
            actor_user_id=actor.id,
            actor_username_snapshot=actor.username,
            host_id=host_id,
            action=action,
            command=command,
            status=status,
            output_preview=_truncate(output_preview),
        )
        return self.audit_repo.create(entry)


def _truncate(text: str | None, max_length: int = _MAX_OUTPUT_PREVIEW_LENGTH) -> str | None:
    if text is None or len(text) <= max_length:
        return text
    return text[:max_length] + "… (tronqué)"