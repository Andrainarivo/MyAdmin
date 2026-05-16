from fastapi import APIRouter, Request, HTTPException
from pydantic import BaseModel
from typing import Optional

from app.services.ssh.service import SSHService
from app.services.ssh.session_manager import session_manager

router = APIRouter(prefix="/api/ssh", tags=["SSH Administration"])
ssh_service = SSHService()

# --- MODÈLES PYDANTIC (Pour la validation du JSON entrant) ---

class OSSelection(BaseModel):
    os_type: str

class AuthSelection(BaseModel):
    auth_type: str

class ConnectionParams(BaseModel):
    hostname: str
    username: str
    password: Optional[str] = None
    port: int = 22

class CommandRequest(BaseModel):
    command: str

# --- ROUTES REST ---

@router.get("/status")
async def get_session_status(request: Request):
    """Vérifie l'état actuel de la session"""
    return {
        "connected": request.session.get("connected", False),
        "os_type": request.session.get("os_type"),
        "auth_type": request.session.get("auth_type"),
        "hostname": request.session.get("hostname"),
        "username": request.session.get("username")
    }

@router.post("/select-os")
async def select_os(payload: OSSelection, request: Request):
    request.session["os_type"] = payload.os_type
    return {"message": "OS sélectionné avec succès", "os_type": payload.os_type}

@router.post("/select-auth")
async def select_auth(payload: AuthSelection, request: Request):
    request.session["auth_type"] = payload.auth_type
    return {"message": "Méthode d'authentification sélectionnée", "auth_type": payload.auth_type}

@router.post("/connect")
async def connect(payload: ConnectionParams, request: Request):
    try:
        with ssh_service.connect(payload.hostname, payload.username, payload.password, payload.port) as client:
            # Succès : on stocke dans la RAM
            token = session_manager.save_credentials({
                "hostname": payload.hostname,
                "username": payload.username,
                "password": payload.password,
                "port": payload.port
            })
    
            # On met à jour le cookie de session
            request.session.update({
                "connected": True,
                "hostname": payload.hostname,
                "username": payload.username,
                "vault_token": token,
                "os_type": request.session.get("os_type", "debian") # Fallback sécurisé
            })
            
        return {"message": "Connexion SSH établie avec succès"}
    except Exception as e:
        raise HTTPException(status_code=401, detail=f"Connexion impossible: {str(e)}")

@router.get("/scan-hardening")
async def scan_hardening(request: Request):
    token = request.session.get("vault_token")
    if not request.session.get("connected") or not token:
        raise HTTPException(status_code=401, detail="Session expirée ou non authentifié")
    
    creds = session_manager.get_credentials(token)
    if not creds:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Données en cache introuvables. Reconnectez-vous.")

    try:
        with ssh_service.connect(creds["hostname"], creds["username"], creds["password"], creds["port"]) as client:
            results = ssh_service.get_hardening_status(
                client, creds["username"], creds["hostname"], request.session.get("os_type"), sudo_password=creds["password"]
            )
        return {"status": "success", "data": results}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.get("/inventory")
async def scan_inventory(request: Request):
    token = request.session.get("vault_token")
    if not request.session.get("connected") or not token:
        raise HTTPException(status_code=401, detail="Session expirée ou non authentifié")
    
    creds = session_manager.get_credentials(token)
    if not creds:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Données en cache introuvables. Reconnectez-vous.")

    try:
        with ssh_service.connect(creds["hostname"], creds["username"], creds["password"], creds["port"]) as client:
            results = ssh_service.get_inventory(
                client, creds["username"], creds["hostname"], request.session.get("os_type"), sudo_password=creds["password"]
            )
        return {"status": "success", "data": results}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/execute-command")
async def execute_live_command(payload: CommandRequest, request: Request):
    token = request.session.get("vault_token")
    if not request.session.get("connected") or not token:
        raise HTTPException(status_code=401, detail="Session expirée ou non authentifié")
    
    creds = session_manager.get_credentials(token)
    if not creds:
        request.session.clear()
        raise HTTPException(status_code=401, detail="Données en cache introuvables. Reconnectez-vous.")

    try:
        with ssh_service.connect(creds["hostname"], creds["username"], creds["password"], creds["port"]) as client:
            output = ssh_service.execute_whitelisted_command(
                client, creds["username"], creds["hostname"], payload.command, request.session.get("os_type"), sudo_password=creds["password"]
            )
        return {"status": "success", "command": payload.command, "output": output}
    except ValueError as ve:
        # Erreur spécifique si la commande n'est pas dans la whitelist
        raise HTTPException(status_code=403, detail=str(ve))
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))

@router.post("/logout")
async def logout(request: Request):
    request.session.clear()
    return {"message": "Déconnexion réussie"}

@router.post("/logout", tags=["Session"])
async def logout(request: Request):
    """Déconnecte l'utilisateur et nettoie la session."""

    token = request.session.get("vault_token")
    if token:
        if hasattr(session_manager, "remove_session"):
            session_manager.remove_session(token)
        else:            # Fallback si la méthode n'existe pas (compatibilité avec d'autres implémentations)
            session_manager._store.pop(token, None)

    request.session.clear()
    return {
        "status": "success",
        "message": "Déconnexion réussie"
        }