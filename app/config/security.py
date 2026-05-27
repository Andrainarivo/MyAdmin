import os
import sys
import bcrypt
import logging

import secrets
from cryptography.fernet import Fernet

from dotenv import load_dotenv

load_dotenv()

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

def hash_password(password: str) -> str:
    """
    Hash a plaintext password using bcrypt with a generated salt.   
    """
    password_bytes = password.encode('utf-8')
    salt = bcrypt.gensalt(rounds=12)  # 12 rounds for good security without being too slow
    hashed = bcrypt.hashpw(password_bytes, salt)
    return hashed.decode('utf-8')

def verify_password(plain_password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a hashed password."""
    try:
        plain_password_bytes = plain_password.encode('utf-8')
        hashed_password_bytes = hashed_password.encode('utf-8')
        return bcrypt.checkpw(plain_password_bytes, hashed_password_bytes)
    except Exception as e:
        logger.error(f"Error occurred while verifying password: {e}")
        return False

def generate_secure_token(length: int = 32) -> str:
    """Generate a secure random token of specified length."""
    return secrets.token_hex(length)

# La Master Key doit être générée une seule fois (ex: Fernet.generate_key()) 
# et stockée précieusement dans GCP Secret Manager ou un Secret K3s.
ENCRYPTION_KEY = os.getenv("ENCRYPTION_KEY")

if not ENCRYPTION_KEY:
    if os.getenv("ENV") == "production":
        logger.critical("CRITICAL: ENCRYPTION_KEY manquante. Arrêt de sécurité.")
        sys.exit(1)
    else:
        # Clé de dev (NE JAMAIS UTILISER EN PROD)
        ENCRYPTION_KEY = Fernet.generate_key().decode()
        logger.warning(f"ATTENTION: Clé de dev générée: {ENCRYPTION_KEY}")

cipher_suite = Fernet(ENCRYPTION_KEY.encode())

def encrypt_credential(data: str) -> str:
    """Chiffre une chaîne de caractères (mot de passe ou clé SSH privée)."""
    if not data:
        return ""
    return cipher_suite.encrypt(data.encode()).decode()

def decrypt_credential(encrypted_data: str) -> str:
    """Déchiffre les données pour une utilisation éphémère en RAM."""
    if not encrypted_data:
        return ""
    return cipher_suite.decrypt(encrypted_data.encode()).decode()