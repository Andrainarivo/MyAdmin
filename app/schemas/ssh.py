"""Contrats d'API pour le cycle de vie d'une session SSH."""
from __future__ import annotations

from datetime import datetime

from pydantic import BaseModel, Field


class ConnectRequest(BaseModel):
    host_id: int


class ConnectResponse(BaseModel):
    ssh_session_id: int
    host_id: int
    expires_at: datetime


class ExecuteCommandRequest(BaseModel):
    command: str = Field(..., min_length=1, max_length=500)


class ExecuteCommandResponse(BaseModel):
    stdout: str
    stderr: str
    exit_status: int
    succeeded: bool