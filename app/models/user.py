import datetime

from sqlalchemy import Column, Integer, String, DateTime, ForeignKey
from sqlalchemy.orm import relationship

from app.config.database import Base

# Modèle de données pour les utilisateurs
class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, index=True, nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=False)
    password_hash = Column(String(255), nullable=False)
    role = Column(String(20), default="operator", nullable=False)  # 'admin' ou 'operator'
    created_at = Column(DateTime, default=datetime.datetime.now(datetime.timezone.utc))

    # Relationships
    tokens = relationship("SessionToken", back_populates="user", cascade="all, delete-orphan")
    logs = relationship("CommandLog", back_populates="user", cascade="all, delete-orphan")

# Modèle de données pour les tokens de session (API Tokens)
class SessionToken(Base):
    __tablename__ = "session_tokens"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    token_hash = Column(String(255), unique=True, index=True, nullable=False)
    ip_address = Column(String(45), nullable=True)  # IPv6 max length is 45 characters
    expires_at = Column(DateTime, nullable=False)
    created_at = Column(DateTime, default=datetime.datetime.now(datetime.timezone.utc))

    # Relationships
    user = relationship("User", back_populates="tokens")