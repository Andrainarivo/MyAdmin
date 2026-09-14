"""Base déclarative SQLAlchemy 2.0 (style typé `Mapped`/`mapped_column`,
plus l'ancien style `Column` + `declarative_base()` legacy utilisé
jusque-là) et mixin de timestamp partagé.

Convention du projet : toutes les dates sont stockées en UTC, sans
information de fuseau (MySQL ne supporte pas vraiment les colonnes
"timezone-aware"). La connexion force la session MySQL en UTC (voir
db/session.py) pour que `server_default=func.now()` soit fiable et
cohérent avec le reste du code applicatif.
"""
from datetime import datetime

from sqlalchemy import DateTime, func
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


class TimestampMixin:
    """created_at est généré par le SERVEUR de base de données à
    l'insertion (`server_default=func.now()`), jamais calculé côté
    Python au chargement du module.

    C'est la correction directe du bug identifié dans le code actuel :
    `default=datetime.datetime.now(...)` y était évalué UNE SEULE FOIS
    à l'import, donnant la même date à toutes les lignes créées depuis
    le démarrage du process.
    """

    created_at: Mapped[datetime] = mapped_column(
        DateTime, server_default=func.now(), nullable=False
    )