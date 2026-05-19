import datetime

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.user import User, SessionToken

# FastAPI va automatiquement chercher le header "Authorization: Bearer ..."
# Le paramètre tokenUrl aide Swagger UI à savoir où s'authentifier
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

def get_current_token(token: str = Depends(oauth2_scheme)) -> str:
    """
    Dépendance intermédiaire : Récupère le token brut du header.
    Ne fait aucune validation, c'est get_current_user qui s'en charge.
    Utile pour les routes qui veulent juste vérifier le statut de la session SSH sans forcément récupérer l'utilisateur.
    """
    if not token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token d'authentification manquant.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return token

def get_current_user(token: str = Depends(oauth2_scheme), db: Session = Depends(get_db)) -> User:
    """
    Dépendance principale : Valide le token, vérifie son expiration, et retourne l'utilisateur associé.
    Si le token est invalide ou expiré, une exception HTTP 401 est levée.
     - On vérifie d'abord que le token existe en base.
     - Ensuite, on vérifie que le token n'est pas expiré.
     - Si tout est bon, on retourne l'utilisateur lié à ce token.
    """
    session_db = db.query(SessionToken).filter(SessionToken.token_hash == token).first()

    if not session_db:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token d'authentification invalide ou introuvable.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Comparaison stricte en UTC pour éviter les problèmes de fuseaux horaires
    now = datetime.datetime.now(datetime.timezone.utc)
    # On s'assure que expires_at est bien en UTC (en cas de données mal formées)
    expires_at = session_db.expires_at.replace(tzinfo=datetime.timezone.utc) if session_db.expires_at.tzinfo is None else session_db.expires_at

    if expires_at < now:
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
    Dépendance d'autorisation : Vérifie que l'utilisateur a le rôle 'admin'.
    """
    if current_user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Privilèges insuffisants. L'accès administrateur est requis."
        )
    return current_user