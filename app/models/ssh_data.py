# app/models/ssh_data.py
import datetime

from sqlalchemy import Column, Integer, String, Text, Boolean, ForeignKey, DateTime
from sqlalchemy.orm import relationship

from app.core.database import Base

class CommandWhitelist(Base):
    """Table permettant aux admins de gérer les commandes autorisées sans redéployer l'API."""
    __tablename__ = "command_whitelists"

    id = Column(Integer, primary_key=True, index=True)
    os_type = Column(String(30), nullable=False, index=True)  # ex: 'debian', 'windows'
    command_name = Column(String(100), nullable=False)        # ex: "Vérifier Firewall"
    regex_pattern = Column(String(255), nullable=False)       # ex: "^sudo ufw status$"
    is_active = Column(Boolean, default=True)


class EncryptedSSHSession(Base):
    """Stockage persistant (mais chiffré) des sessions SSH."""
    __tablename__ = "ssh_sessions"

    id = Column(Integer, primary_key=True, index=True)
    # Lié au token de l'API : Si l'utilisateur se déconnecte, on purge la session SSH
    api_token_id = Column(Integer, ForeignKey("session_tokens.id", ondelete="CASCADE"), unique=True)
    
    target_host = Column(String(255), nullable=False)
    target_port = Column(Integer, default=22)
    target_user = Column(String(100), nullable=False)
    
    # LE COFFRE-FORT : Mots de passe ou clés chiffrés en AES
    encrypted_password_or_key = Column(Text, nullable=False) 
    
    expires_at = Column(DateTime, nullable=False)

    # Relation avec le SessionToken
    api_token = relationship("SessionToken")