"""Moteur SQLAlchemy, fabrique de sessions, et dépendance FastAPI get_db().

`init_command="SET time_zone = '+00:00'"` force chaque connexion MySQL à
raisonner en UTC — c'est ce qui rend `server_default=func.now()` (voir
db/base.py) cohérent avec le reste de l'application, qui manipule
uniquement des `datetime.utcnow()` naïfs (voir repositories/).
"""
from collections.abc import Generator

from sqlalchemy import create_engine
from sqlalchemy.orm import Session, sessionmaker

from app.core.config import get_settings

settings = get_settings()

engine = create_engine(
    settings.database_url,
    pool_pre_ping=True,
    connect_args={"init_command": "SET time_zone = '+00:00'"},
)

SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False)


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
        db.commit()
    except Exception:
        db.rollback()
        raise
    finally:
        db.close()