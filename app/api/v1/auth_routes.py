import datetime

from fastapi import APIRouter, Depends, HTTPException, status, Request
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.models.user import User, SessionToken
from app.models.audit import CommandLog
from app.api.schemas import UserCreate, UserResponse, LoginRequest, TokenResponse
from app.core.security import hash_password, verify_password, generate_secure_token

router = APIRouter(prefix="/auth", tags=["Authentication"])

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
def login(credentials: LoginRequest, request: Request, db: Session = Depends(get_db)):
    # Find user by username
    user = db.query(User).filter(User.username == credentials.username).first()
    if not user or not verify_password(credentials.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password")

    # Generate session token
    token_value = generate_secure_token()
    token_hash = hash_password(token_value)
    expires_at = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)  # Token valid for 1 hour

    session_token = SessionToken(
        user_id=user.id,
        token_hash=token_hash,
        ip_address=request.client.host if request.client else None,
        expires_at=expires_at
    )
    db.add(session_token)
    db.commit()

    return TokenResponse(token=token_value, expires_at=expires_at)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(token: str, db: Session = Depends(get_db)):
    # Find session token by token hash
    session_token = db.query(SessionToken).filter(SessionToken.token_hash == hash_password(token)).first()
    if not session_token:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid token")

    # Delete the session token to log out
    db.delete(session_token)
    db.commit()