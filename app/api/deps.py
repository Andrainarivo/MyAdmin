"""Dépendances FastAPI.

Un fournisseur par repository, puis un fournisseur par service qui les
compose — c'est le câblage explicite de l'architecture en couches
qu'on a posée depuis le début. Aucune route ne doit importer un
repository directement : toujours via un service.
"""
from __future__ import annotations

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.security import hash_token
from app.db.session import get_db
from app.models.session_token import SessionToken
from app.models.user import User
from app.repositories.audit_repository import AuditRepository
from app.repositories.host_repository import HostRepository
from app.repositories.session_token_repository import SessionTokenRepository
from app.repositories.ssh_session_repository import SSHSessionRepository
from app.repositories.user_repository import UserRepository
from app.repositories.whitelist_repository import WhitelistRepository
from app.services.audit_service import AuditService
from app.services.auth_service import AuthService
from app.services.host_service import HostService
from app.services.ssh.orchestrator import SSHOrchestrator

_bearer_scheme = HTTPBearer(auto_error=False)


# --- Repositories ---


def get_user_repository(db: Session = Depends(get_db)) -> UserRepository:
    return UserRepository(db)


def get_session_token_repository(db: Session = Depends(get_db)) -> SessionTokenRepository:
    return SessionTokenRepository(db)


def get_host_repository(db: Session = Depends(get_db)) -> HostRepository:
    return HostRepository(db)


def get_ssh_session_repository(db: Session = Depends(get_db)) -> SSHSessionRepository:
    return SSHSessionRepository(db)


def get_whitelist_repository(db: Session = Depends(get_db)) -> WhitelistRepository:
    return WhitelistRepository(db)


def get_audit_repository(db: Session = Depends(get_db)) -> AuditRepository:
    return AuditRepository(db)


# --- Services ---


def get_auth_service(
    user_repo: UserRepository = Depends(get_user_repository),
    token_repo: SessionTokenRepository = Depends(get_session_token_repository),
) -> AuthService:
    return AuthService(user_repo, token_repo)


def get_audit_service(
    audit_repo: AuditRepository = Depends(get_audit_repository),
) -> AuditService:
    return AuditService(audit_repo)


def get_host_service(
    host_repo: HostRepository = Depends(get_host_repository),
) -> HostService:
    return HostService(host_repo)


def get_ssh_orchestrator(
    host_repo: HostRepository = Depends(get_host_repository),
    ssh_session_repo: SSHSessionRepository = Depends(get_ssh_session_repository),
    whitelist_repo: WhitelistRepository = Depends(get_whitelist_repository),
    audit_service: AuditService = Depends(get_audit_service),
) -> SSHOrchestrator:
    return SSHOrchestrator(host_repo, ssh_session_repo, whitelist_repo, audit_service)


# --- Authentification ---


def get_bearer_token(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> str:
    if credentials is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentification requise.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credentials.credentials


def get_current_session_token(
    raw_token: str = Depends(get_bearer_token),
    token_repo: SessionTokenRepository = Depends(get_session_token_repository),
) -> SessionToken:
    """Requête directement le repository plutôt que de passer par
    AuthService : ça permet à get_current_user (ci-dessous) de dériver
    l'utilisateur sans refaire une deuxième requête BDD."""
    session_token = token_repo.get_valid_by_hash(hash_token(raw_token))
    if session_token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Token invalide ou expiré.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return session_token


def get_current_user(
    session_token: SessionToken = Depends(get_current_session_token),
) -> User:
    return session_token.user