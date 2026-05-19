from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from pydantic import BaseModel

from app.core.database import get_db
from app.api.deps import get_current_admin
from app.models.user import User
from app.models.ssh_data import CommandWhitelist

router = APIRouter(prefix="/api/v1/admin", tags=["Administration Globale"])

class WhitelistCreate(BaseModel):
    os_type: str
    command_name: str
    regex_pattern: str

@router.post("/whitelists")
def add_whitelist_rule(
    payload: WhitelistCreate,
    db: Session = Depends(get_db),
    admin_user: User = Depends(get_current_admin) # Sécurité maximale
):
    """Ajoute une nouvelle règle regex à la base de données."""
    new_rule = CommandWhitelist(
        os_type=payload.os_type,
        command_name=payload.command_name,
        regex_pattern=payload.regex_pattern
    )
    db.add(new_rule)
    db.commit()
    return {"message": f"Règle '{payload.command_name}' ajoutée par {admin_user.username}."}