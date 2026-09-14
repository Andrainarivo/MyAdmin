"""Routes d'authentification.

Pas de création de compte via l'API : le compte admin unique est créé
au moment de l'installation par `python3 -m app.cli create-admin` (voir
app/cli.py), jamais par une route HTTP publique. Seul le changement de
mot de passe est exposé ici, pour un utilisateur déjà connecté.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.deps import (
    get_audit_service,
    get_auth_service,
    get_bearer_token,
    get_current_user,
    get_user_repository,
)
from app.models.audit_log import AuditAction
from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.auth import ChangePasswordRequest, LoginRequest, TokenResponse, UserResponse
from app.services.audit_service import AuditService
from app.services.auth_service import AuthError, AuthService

router = APIRouter(prefix="/auth", tags=["auth"])


@router.get("/setup/status")
def setup_status(user_repo: UserRepository = Depends(get_user_repository)) -> dict[str, bool]:
    """Permet à un client de savoir si `create-admin` a déjà été exécuté
    — utile pour afficher un message clair plutôt qu'un login qui échoue
    silencieusement si l'installation n'est pas terminée."""
    return {"is_configured": user_repo.count() > 0}


@router.post("/login", response_model=TokenResponse)
def login(
    payload: LoginRequest,
    request: Request,
    auth_service: AuthService = Depends(get_auth_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> TokenResponse:
    try:
        result = auth_service.login(
            username=payload.username,
            password=payload.password,
            ip_address=request.client.host if request.client else None,
        )
    except AuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    audit_service.record(action=AuditAction.LOGIN, actor=result.user, status="success")
    return TokenResponse(access_token=result.raw_token, expires_at=result.expires_at)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(
    raw_token: str = Depends(get_bearer_token),
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> None:
    """Exige un token encore valide (via get_current_user) : on ne peut
    journaliser correctement un logout que si on sait encore, au moment
    de l'appel, qui se déconnecte."""
    auth_service.logout(raw_token)
    audit_service.record(action=AuditAction.LOGOUT, actor=current_user, status="success")


@router.get("/me", response_model=UserResponse)
def get_me(current_user: User = Depends(get_current_user)) -> UserResponse:
    return UserResponse.model_validate(current_user)


@router.patch("/password", status_code=status.HTTP_204_NO_CONTENT)
def change_password(
    payload: ChangePasswordRequest,
    current_user: User = Depends(get_current_user),
    auth_service: AuthService = Depends(get_auth_service),
    audit_service: AuditService = Depends(get_audit_service),
) -> None:
    try:
        auth_service.change_password(
            current_user, payload.current_password, payload.new_password
        )
    except AuthError as exc:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=str(exc)) from exc

    audit_service.record(action=AuditAction.PASSWORD_CHANGED, actor=current_user, status="success")