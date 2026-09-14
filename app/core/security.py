"""Primitives de sécurité : mots de passe, tokens opaques, chiffrement Fernet.

Aucune logique d'authentification (qui a le droit de faire quoi) ne vit
ici : ce fichier ne fait que des opérations cryptographiques pures,
sans connaître User, SessionToken ou la base de données.
"""
from __future__ import annotations

import hashlib
import secrets

import bcrypt
from cryptography.fernet import Fernet

from app.core.config import get_settings


def hash_password(plain_password: str) -> str:
    return bcrypt.hashpw(plain_password.encode(), bcrypt.gensalt()).decode()


def verify_password(plain_password: str, password_hash: str) -> bool:
    return bcrypt.checkpw(plain_password.encode(), password_hash.encode())


def generate_session_token() -> tuple[str, str]:
    """Retourne (token_en_clair, token_hash).

    Seul le hash part en base de données. Le token en clair n'est renvoyé
    qu'une fois, dans la réponse HTTP du login — exactement comme un mot
    de passe : s'il est perdu, on en régénère un, on ne le retrouve pas.
    """
    raw_token = secrets.token_hex(32)
    return raw_token, hash_token(raw_token)


def hash_token(raw_token: str) -> str:
    """SHA-256 suffit ici : le token est déjà à haute entropie (32 octets
    aléatoires via secrets.token_hex). Ce n'est pas un mot de passe
    utilisateur à ralentir contre le brute-force, bcrypt serait inutile.

    Point critique : c'est CETTE fonction qui doit être appelée sur le
    token reçu dans le header Authorization avant toute comparaison ou
    recherche en base — y compris au logout (c'est l'oubli de cet appel
    qui rendait le logout actuel inopérant).
    """
    return hashlib.sha256(raw_token.encode()).hexdigest()


def get_fernet() -> Fernet:
    return Fernet(get_settings().encryption_key.encode())


def encrypt_secret(plain_value: str) -> str:
    """Chiffre un mot de passe ou une clé privée SSH avant stockage en base."""
    return get_fernet().encrypt(plain_value.encode()).decode()


def decrypt_secret(encrypted_value: str) -> str:
    return get_fernet().decrypt(encrypted_value.encode()).decode()