"""Routes de gestion des hôtes gérés (ManagedHost)."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.api.deps import get_current_user, get_host_service
from app.models.user import User
from app.schemas.host import HostCreate, HostResponse
from app.services.host_service import HostAlreadyRegisteredError, HostService

router = APIRouter(prefix="/hosts", tags=["hosts"])


@router.get("", response_model=list[HostResponse])
def list_hosts(
    _current_user: User = Depends(get_current_user),
    host_service: HostService = Depends(get_host_service),
) -> list[HostResponse]:
    return [HostResponse.model_validate(h) for h in host_service.list_hosts()]


@router.post("", response_model=HostResponse, status_code=status.HTTP_201_CREATED)
def register_host(
    payload: HostCreate,
    current_user: User = Depends(get_current_user),
    host_service: HostService = Depends(get_host_service),
) -> HostResponse:
    try:
        host = host_service.register_host(
            hostname=payload.hostname,
            port=payload.port,
            os_type=payload.os_type,
            remote_username=payload.remote_username,
            label=payload.label,
            created_by=current_user,
        )
    except HostAlreadyRegisteredError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    return HostResponse.model_validate(host)