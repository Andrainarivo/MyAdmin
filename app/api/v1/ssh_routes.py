from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.core.database import get_db
from app.core.security import encrypt_credential, decrypt_credential
from app.api.deps import get_current_user, get_current_token # Dépendances d'auth
from app.models.user import User, SessionToken
from app.models.ssh_data import EncryptedSSHSession
from app.models.audit import CommandLog
from app.services.ssh.service import SSHService

router = APIRouter(prefix="/api/v1/ssh", tags=["SSH Administration"])
ssh_service = SSHService()

# --- MODÈLES PYDANTIC ---

class ConnectionParams(BaseModel):
    hostname: str
    username: str
    password: Optional[str] = None
    port: int = 22
    os_type: str = "debian" # Valeur par défaut robuste 

class CommandRequest(BaseModel):
    command: str

# --- ROUTES REST ---

@router.get("/status")
def get_session_status(
    db: Session = Depends(get_db), 
    current_token: SessionToken = Depends(get_current_token)
):
    """Vérifie si une session SSH active existe en BDD pour ce token API."""
    ssh_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == current_token.id).first()
    
    if not ssh_session:
        return {"connected": False}
        
    return {
        "connected": True,
        "hostname": ssh_session.target_host,
        "username": ssh_session.target_user,
        "os_type": ssh_session.os_type
    }


@router.post("/connect")
def connect_and_store(
    payload: ConnectionParams, 
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_current_token)
):
    """Teste la connexion SSH et chiffre les accès en BDD."""
    try:
        # 1. Test de la connexion en temps réel
        with ssh_service.connect(payload.hostname, payload.username, payload.password, payload.port) as client:
            
            # 2. Nettoyage d'une éventuelle ancienne session SSH pour ce token
            old_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == current_token.id).first()
            if old_session:
                db.delete(old_session)
            
            # 3. Stockage sécurisé en Base de données (AES-256)
            new_ssh_session = EncryptedSSHSession(
                api_token_id=current_token.id,
                target_host=payload.hostname,
                target_port=payload.port,
                target_user=payload.username,
                os_type=payload.os_type,
                encrypted_password_or_key=encrypt_credential(payload.password) if payload.password else "",
                expires_at=current_token.expires_at # Calqué sur l'expiration de l'API
            )
            db.add(new_ssh_session)
            db.commit()
            
        return {"message": "Connexion SSH établie et coffre-fort verrouillé."}
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Connexion impossible: {str(e)}")


def _get_active_ssh_session(db: Session, token_id: int) -> EncryptedSSHSession:
    """Fonction utilitaire interne pour récupérer la session."""
    ssh_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == token_id).first()
    if not ssh_session:
        raise HTTPException(status_code=401, detail="Aucune connexion SSH active en base de données.")
    return ssh_session


@router.get("/scan-hardening")
def scan_hardening(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    current_token: SessionToken = Depends(get_current_token)
):
    ssh_session = _get_active_ssh_session(db, current_token.id)
    plain_password = decrypt_credential(ssh_session.encrypted_password_or_key)

    try:
        with ssh_service.connect(ssh_session.target_host, ssh_session.target_user, plain_password, ssh_session.target_port) as client:
            results = ssh_service.get_hardening_status(
                client, ssh_session.target_user, ssh_session.target_host, ssh_session.os_type, sudo_password=plain_password
            )
        return {"status": "success", "data": results}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        del plain_password # Nettoyage manuel de la RAM par sécurité


@router.get("/inventory")
def scan_inventory(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    current_token: SessionToken = Depends(get_current_token)
):
    ssh_session = _get_active_ssh_session(db, current_token.id)
    plain_password = decrypt_credential(ssh_session.encrypted_password_or_key)

    try:
        with ssh_service.connect(ssh_session.target_host, ssh_session.target_user, plain_password, ssh_session.target_port) as client:
            results = ssh_service.get_inventory(
                client, ssh_session.target_user, ssh_session.target_host, ssh_session.os_type, sudo_password=plain_password
            )
        return {"status": "success", "data": results}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        del plain_password


@router.post("/execute-command")
def execute_live_command(
    payload: CommandRequest, 
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    current_token: SessionToken = Depends(get_current_token)
):
    ssh_session = _get_active_ssh_session(db, current_token.id)
    plain_password = decrypt_credential(ssh_session.encrypted_password_or_key)
    output = ""
    status_str = "SUCCESS"

    try:
        with ssh_service.connect(ssh_session.target_host, ssh_session.target_user, plain_password, ssh_session.target_port) as client:
            output = ssh_service.execute_whitelisted_command(
                client, ssh_session.target_user, ssh_session.target_host, payload.command, ssh_session.os_type, sudo_password=plain_password
            )
        return {"status": "success", "command": payload.command, "output": output}
    
    except ValueError as ve:
        status_str = "REJECTED_WHITELIST"
        raise HTTPException(status_code=403, detail=str(ve))
    except Exception as e:
        status_str = "FAILURE"
        output = str(e)
        raise HTTPException(status_code=500, detail=str(e))
        
    finally:
        del plain_password
        # AUDIT TRAIL : Écriture dans la table MySQL des logs
        log_entry = CommandLog(
            user_id=current_user.id,
            target_hostname=ssh_session.target_host,
            command=payload.command,
            status=status_str,
            output_preview=output[:500] # On stocke les 500 premiers caractères pour l'audit
        )
        db.add(log_entry)
        db.commit()


@router.post("/disconnect")
def disconnect_ssh(
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_current_token)
):
    """Purge uniquement la session SSH sans déconnecter l'utilisateur de l'API."""
    ssh_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == current_token.id).first()
    if ssh_session:
        db.delete(ssh_session)
        db.commit()
    return {"message": "Tunnel SSH fermé et identifiants purgés de la base de données."}