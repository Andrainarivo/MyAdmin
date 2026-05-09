from fastapi import APIRouter, Request, Form, HTTPException
import paramiko
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates

from app.services.ssh.service import SSHService
from app.services.ssh.session_manager import session_manager
router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
ssh_service = SSHService()
#session_manager = SSHSessionManager()

@router.get("/", response_class=HTMLResponse)
async def index(request: Request):
    action = request.query_params.get("action")
    if action in ["logout", "reset"]:
        request.session.clear()
    return templates.TemplateResponse(request=request, name="index.html", context={"session": request.session})

@router.post("/select-os")
async def select_os(request: Request, os_type: str = Form(...)):
    request.session["os_type"] = os_type
    return templates.TemplateResponse(request=request, name="index.html", context={"session": request.session})

@router.post("/select-auth")
async def select_auth(request: Request, auth_type: str = Form(...)):
    request.session["auth_type"] = auth_type
    return templates.TemplateResponse(request=request, name="index.html", context={"session": request.session})

@router.post("/connect", response_class=HTMLResponse)
async def connect(request: Request, hostname: str = Form(...), username: str = Form(...), 
                  password: str = Form(None), port: int = Form(22)):
    try:
        with ssh_service.connect(hostname, username, password, port) as client:
            # Test de connexion réussi, on stocke les infos en session
            token = session_manager.save_credentials({
                "hostname": hostname,
                "username": username,
                "password": password,
                "port": port
            })
    
            request.session.update({
                "connected": True,
                "hostname": hostname,
                "username": username,
                "vault_token": token,
                "os_type": request.session.get("os_type", "linux")  # Valeur par défaut si non sélectionné
            })
        return templates.TemplateResponse(request=request, name="index.html", context={"session": request.session})

    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={
            "error_message": f"Connexion impossible: {str(e)}", "session": request.session
        })

@router.post("/scan-hardening", response_class=HTMLResponse)
async def scan_hardening(request: Request):
    token = request.session.get("vault_token")
    if not request.session.get("connected") or not token:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Session expirée", "session": request.session})
    
    # Récupération sécurisée depuis la RAM
    creds = session_manager.get_credentials(token)
    if not creds:
        request.session.clear()
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Données en cache introuvables. Reconnectez-vous.", "session": request.session})

    try:
        with ssh_service.connect(creds["hostname"], creds["username"], creds["password"], creds["port"]) as client:
            # On passe le mot de passe pour les éventuelles commandes sudo
            results = ssh_service.get_hardening_status(
                client, creds["username"], creds["hostname"], request.session.get("os_type"), sudo_password=creds["password"]
            )
        return templates.TemplateResponse(request=request, name="index.html", context={
            "hardening_results": results, "session": request.session
        })
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": str(e), "session": request.session})

@router.post("/inventory", response_class=HTMLResponse)
async def scan_inventory(request: Request):
    token = request.session.get("vault_token")
    if not request.session.get("connected") or not token:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Session expirée", "session": request.session})
    
    creds = session_manager.get_credentials(token)
    if not creds:
        request.session.clear()
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Données en cache introuvables. Reconnectez-vous.", "session": request.session})

    try:
        with ssh_service.connect(creds["hostname"], creds["username"], creds["password"], creds["port"]) as client:
            results = ssh_service.get_inventory(
                client, creds["username"], creds["hostname"], request.session.get("os_type"), sudo_password=creds["password"]
            )
        return templates.TemplateResponse(request=request, name="index.html", context={"inventory": results, "session": request.session})
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": str(e), "session": request.session})

@router.post("/execute-command", response_class=HTMLResponse)
async def execute_live_command(request: Request, command: str = Form(...)):
    token = request.session.get("vault_token")
    if not request.session.get("connected") or not token:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Session expirée", "session": request.session})
    
    creds = session_manager.get_credentials(token)
    if not creds:
        request.session.clear()
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Données en cache introuvables. Reconnectez-vous.", "session": request.session})

    try:
        with ssh_service.connect(creds["hostname"], creds["username"], creds["password"], creds["port"]) as client:
            output = ssh_service.execute_whitelisted_command(
                client, creds["username"], creds["hostname"], command, request.session.get("os_type"), sudo_password=creds["password"]
            )
        return templates.TemplateResponse(request=request, name="index.html", context={
            "live_output": output, "last_command": command, "session": request.session
        })
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": str(e), "session": request.session})