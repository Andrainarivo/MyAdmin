import datetime
import hashlib

from fastapi import Depends, HTTPException, status
from fastapi.security import OAuth2PasswordBearer
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.models.user import User, SessionToken

# Dépendances d'authentification et d'autorisation centralisées pour éviter la redondance dans les routes
oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

# --- DÉPENDANCES DE SÉCURITÉ ET AUTHENTIFICATION ---

# Cette fonction est utilisée dans les routes qui veulent juste vérifier le statut de la session SSH sans forcément récupérer l'utilisateur complet, juste le token.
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

# Cette fonction est utilisée dans la plupart des routes pour valider le token et récupérer l'utilisateur associé.
def get_valid_session_token(
    db: Session = Depends(get_db), 
    token_str: str = Depends(get_current_token)
) -> SessionToken:
    """Récupère et valide l'existence du token dans la BDD."""
    
    # On applique le même traitement qu'au login pour retrouver le hash correspondant
    target_hash = hashlib.sha256(token_str.encode()).hexdigest()
    
    current_token = db.query(SessionToken).filter(SessionToken.token_hash == target_hash).first()
    
    if not current_token:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token d'authentification invalide ou introuvable.",
            headers={"WWW-Authenticate": "Bearer"},
        )
        
    # Vérification de l'expiration du token
    if current_token.expires_at:
            now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) 
            if current_token.expires_at < now:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED, 
                    detail="Token expiré."
                )
                
    return current_token

# Cette fonction est utilisée dans les routes qui nécessitent de connaître l'utilisateur complet (ex: pour vérifier les rôles, ou simplement pour logguer qui fait quoi)
def get_current_user(
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_valid_session_token)
) -> User:
    """Récupère l'utilisateur associé au token préalablement validé."""
    user = db.query(User).filter(User.id == current_token.user_id).first()
    if not user:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail="Utilisateur introuvable."
        )
    return user

# Cette fonction est utilisée dans les routes d'administration pour s'assurer que l'utilisateur a les privilèges nécessaires.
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