"""Contrats d'API pour ManagedHost."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from app.models.managed_host import OSFamily as OSType


class HostCreate(BaseModel):
    hostname: str = Field(..., min_length=1, max_length=255)
    port: int = Field(default=22, ge=1, le=65535)
    os_type: OSType
    remote_username: str = Field(..., min_length=1, max_length=100)
    label: str | None = Field(default=None, max_length=100)


class HostResponse(BaseModel):
    id: int
    hostname: str
    port: int
    os_type: OSType
    remote_username: str
    label: str | None
    is_active: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)