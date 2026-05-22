from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel
from sqlalchemy.orm import Session
import paramiko

from app.config.database import get_db
from app.config.security import encrypt_credential, decrypt_credential
from app.api.deps import get_current_user, get_valid_session_token  # Dépendances d'auth
from app.models.user import User, SessionToken
from app.models.ssh_data import EncryptedSSHSession
from app.models.audit import CommandLog
from app.services.ssh.service import SSHService

router = APIRouter()
ssh_service = SSHService()

# --- MODÈLES PYDANTIC ---

class ConnectionParams(BaseModel):
    hostname: str
    username: str
    password: Optional[str] = None
    port: int = 22
    os_type: str = "debian" 

class CommandRequest(BaseModel):
    command: str

# --- FONCTIONS UTILITAIRES ---

# Fonction utilitaire interne pour éviter la redondance dans les routes SSH qui ont besoin de vérifier l'existence d'une session active.
def _get_active_ssh_session(db: Session, token_id: int) -> EncryptedSSHSession:
    """Fonction utilitaire interne pour récupérer la session SSH active."""
    ssh_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == token_id).first()
    if not ssh_session:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, 
            detail="Aucune connexion SSH active. Veuillez vous connecter via /connect d'abord."
        )
    return ssh_session

# --- ROUTES SSH --- 

# Route de vérification de session SSH : vérifie si une session SSH active existe pour le token API fourni, et retourne des infos basiques sur la session.
@router.get("/status")
def get_session_status(
    db: Session = Depends(get_db), 
    current_token: SessionToken = Depends(get_valid_session_token)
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

# Route de connexion SSH : établit la connexion, chiffre les identifiants et stocke en BDD.
@router.post("/connect")
def connect_and_store(
    payload: ConnectionParams, 
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_valid_session_token)
):
    """Teste la connexion SSH et chiffre les accès en BDD."""
    try:
        with ssh_service.connect(payload.hostname, payload.username, payload.password, payload.port) as client:
            # Nettoyage d'une éventuelle ancienne session
            old_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == current_token.id).first()
            if old_session:
                db.delete(old_session)
            
            # Chiffrage et stockage
            new_ssh_session = EncryptedSSHSession(
                api_token_id=current_token.id,
                target_host=payload.hostname,
                target_port=payload.port,
                target_user=payload.username,
                os_type=payload.os_type,
                encrypted_password_or_key=encrypt_credential(payload.password) if payload.password else "",
                expires_at=current_token.expires_at
            )
            db.add(new_ssh_session)
            db.commit()
            
        return {"message": "Connexion SSH établie et coffre-fort verrouillé."}
    except (paramiko.AuthenticationException, paramiko.SSHException, IOError) as e:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=f"Connexion impossible: {str(e)}")

# Route de scan de hardening : exécute des commandes prédéfinies pour évaluer le niveau de sécurisation du système distant.
@router.get("/scan-hardening", dependencies=[Depends(get_current_user)])
def scan_hardening(
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_valid_session_token)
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
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))
    finally:
        del plain_password 

# Route d'inventaire : collecte des informations sur le système distant (processus, services, utilisateurs, etc.) via des commandes prédéfinies.
@router.get("/inventory", dependencies=[Depends(get_current_user)])
def scan_inventory(
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_valid_session_token)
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
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))
    finally:
        del plain_password

# Route d'exécution de commande : exécute une commande spécifique sur le système distant, avec vérification de la whitelist et journalisation.
@router.post("/execute-command")
def execute_live_command(
    payload: CommandRequest, 
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    current_token: SessionToken = Depends(get_valid_session_token)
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
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(ve))
    except Exception as e:
        status_str = "FAILURE"
        output = str(e)
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(e))
        
    finally:
        del plain_password
        log_entry = CommandLog(
            user_id=current_user.id,
            target_hostname=ssh_session.target_host,
            command=payload.command,
            status=status_str,
            output_preview=output[:500] 
        )
        db.add(log_entry)
        db.commit()

# Route de déconnexion SSH : supprime la session SSH active de la base de données, mais laisse le token API intact pour permettre une reconnexion rapide.
@router.post("/disconnect")
def disconnect_ssh(
    db: Session = Depends(get_db),
    current_token: SessionToken = Depends(get_valid_session_token)
):
    """Purge uniquement la session SSH sans déconnecter l'utilisateur de l'API."""
    ssh_session = db.query(EncryptedSSHSession).filter(EncryptedSSHSession.api_token_id == current_token.id).first()
    if ssh_session:
        db.delete(ssh_session)
        db.commit()
    return {"message": "Tunnel SSH fermé et identifiants purgés de la base de données."}