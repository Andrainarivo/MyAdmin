import datetime
import hashlib

from fastapi import APIRouter, Depends, HTTPException, status, Request
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session

from app.config.database import get_db
from app.models.user import User, SessionToken
from app.models.audit import CommandLog
from app.api.schemas import UserCreate, UserResponse, TokenResponse
from app.config.security import hash_password, verify_password, generate_secure_token
from app.api.deps import get_current_token # Pour la route de logout, on n'a pas besoin de récupérer l'utilisateur complet, juste le token pour le supprimer en base.

router = APIRouter()

@router.post("/signup", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def signup(user_create: UserCreate, db: Session = Depends(get_db)):
    # Check if username or email already exists
    if db.query(User).filter((User.username == user_create.username) | (User.email == user_create.email)).first():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Username or email already exists")

    # Create new user
    new_user = User(
        username=user_create.username,
        email=user_create.email,
        password_hash=hash_password(user_create.password)
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    return new_user


@router.post("/login", response_model=TokenResponse)
def login(form_data: OAuth2PasswordRequestForm = Depends(), request: Request = None, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == form_data.username).first()
    if not user or not verify_password(form_data.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    token_value = generate_secure_token()
    
    # On utilise SHA-256 : rapide et identique à chaque calcul pour un même token
    token_hash = hashlib.sha256(token_value.encode()).hexdigest()
    
    expires_at = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None) + datetime.timedelta(hours=1)

    session_token = SessionToken(
        user_id=user.id,
        token_hash=token_hash,
        ip_address=request.client.host if request.client else None,
        expires_at=expires_at
    )
    db.add(session_token)
    db.commit()

    return TokenResponse(access_token=token_value, token_type="bearer", expires_at=expires_at)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    db: Session = Depends(get_db),
    token_string: str = Depends(get_current_token) # Intercepte le Bearer token automatiquement !
):
    """Détruit le token de session en base de données."""
    session_entry = db.query(SessionToken).filter(SessionToken.token_hash == token_string).first()
    
    if session_entry:
        db.delete(session_entry)
        db.commit()
        
    return