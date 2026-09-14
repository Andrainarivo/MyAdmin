"""Routes SSH : connexion à un hôte enregistré, exécution de commande
whitelistée, déconnexion.

Chaque exception métier est traduite vers le code HTTP le plus précis
possible — 502/504 pour les échecs côté serveur distant, pas un 500
générique qui masquerait la nature du problème.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import get_current_session_token, get_current_user, get_ssh_orchestrator
from app.models.session_token import SessionToken
from app.models.user import User
from app.schemas.ssh import ConnectRequest, ConnectResponse, ExecuteCommandRequest, ExecuteCommandResponse
from app.services.ssh.connection import SSHConnectionError
from app.services.ssh.executor import SSHCommandTimeoutError
from app.services.ssh.orchestrator import (
    CommandRejectedError,
    HostNotFoundError,
    NoActiveSSHSessionError,
    SSHOrchestrator,
)

router = APIRouter(prefix="/ssh", tags=["ssh"])


@router.post("/connect", response_model=ConnectResponse)
def connect(
    payload: ConnectRequest,
    current_user: User = Depends(get_current_user),
    session_token: SessionToken = Depends(get_current_session_token),
    orchestrator: SSHOrchestrator = Depends(get_ssh_orchestrator),
) -> ConnectResponse:
    try:
        ssh_session = orchestrator.connect(session_token, payload.host_id, current_user)
    except HostNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except SSHConnectionError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc

    return ConnectResponse(
        ssh_session_id=ssh_session.id,
        host_id=ssh_session.host_id,
        expires_at=ssh_session.expires_at,
    )


@router.post("/execute-command", response_model=ExecuteCommandResponse)
def execute_command(
    payload: ExecuteCommandRequest,
    current_user: User = Depends(get_current_user),
    session_token: SessionToken = Depends(get_current_session_token),
    orchestrator: SSHOrchestrator = Depends(get_ssh_orchestrator),
) -> ExecuteCommandResponse:
    try:
        result = orchestrator.execute_command(session_token, payload.command, current_user)
    except NoActiveSSHSessionError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except CommandRejectedError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except HostNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except SSHConnectionError as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc)) from exc
    except SSHCommandTimeoutError as exc:
        raise HTTPException(status_code=status.HTTP_504_GATEWAY_TIMEOUT, detail=str(exc)) from exc

    return ExecuteCommandResponse(
        stdout=result.stdout,
        stderr=result.stderr,
        exit_status=result.exit_status,
        succeeded=result.succeeded,
    )


@router.post("/disconnect", status_code=status.HTTP_204_NO_CONTENT)
def disconnect(
    current_user: User = Depends(get_current_user),
    session_token: SessionToken = Depends(get_current_session_token),
    orchestrator: SSHOrchestrator = Depends(get_ssh_orchestrator),
) -> None:
    orchestrator.disconnect(session_token, current_user)