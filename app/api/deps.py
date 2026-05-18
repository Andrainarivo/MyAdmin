# app/api/deps.py
import datetime

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.user import User, SessionToken

# FastAPI va automatiquement chercher le header "Authorization: Bearer ..."
# Le paramètre tokenUrl aide Swagger UI à savoir où s'authentifier
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    """
    Dépendance principale : Vérifie que le token existe et n'est pas expiré.
    Retourne l'objet User complet.
    """
    session_db = db.query(SessionToken).filter(SessionToken.token_hash == token).first()

    if not session_db:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token d'authentification invalide ou introuvable.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if session_db.expires_at < datetime.datetime.utcnow():
        # Nettoyage automatique en base si le token est expiré
        db.delete(session_db)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session expirée. Veuillez vous reconnecter.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return session_db.user


def get_current_admin(current_user: User = Depends(get_current_user)) -> User:
    """
    Dépendance stricte : Exécute d'abord get_current_user, puis vérifie le rôle.
    À utiliser pour verrouiller les routes d'administration (comme les whitelists).
    """
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privilèges insuffisants. L'accès administrateur est requis."
        )
    return current_user