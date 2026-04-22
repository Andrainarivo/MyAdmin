from fastapi import APIRouter, Request, Form, HTTPException
import paramiko
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from app.services.ssh.service import SSHService

router = APIRouter()
templates = Jinja2Templates(directory="app/templates")
ssh_service = SSHService()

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
            request.session["hostname"] = hostname
            request.session["username"] = username
            request.session["password"] = password
            request.session["port"] = port
            request.session["connected"] = True
        return templates.TemplateResponse(request=request, name="index.html", context={"session": request.session})
    except paramiko.AuthenticationException:
        return templates.TemplateResponse(request=request, name="index.html", context={
            "error_message": "Authentification refusée.", "session": request.session
        })
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={
            "error_message": f"Connexion impossible: {str(e)}", "session": request.session
        })

@router.post("/scan-hardening", response_class=HTMLResponse)
async def scan_hardening(request: Request):
    if not request.session.get("connected"):
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Session expirée", "session": request.session})
    try:
        s = request.session
        with ssh_service.connect(s["hostname"], s["username"], s["password"], s["port"]) as client:
            results = ssh_service.get_hardening_status(client, s["username"], s["hostname"], s["os_type"])
        return templates.TemplateResponse(request=request, name="index.html", context={
            "hardening_results": results, "session": s
        })
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": str(e), "session": request.session})

@router.post("/inventory", response_class=HTMLResponse)
async def scan_inventory(request: Request):
    if not request.session.get("connected"):
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Session expirée", "session": request.session})
    try:
        s = request.session
        with ssh_service.connect(s["hostname"], s["username"], s["password"], s["port"]) as client:
            results = ssh_service.get_inventory(client, s["username"], s["hostname"], s["os_type"])
        return templates.TemplateResponse(request=request, name="index.html", context={"inventory": results, "session": s})
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": str(e), "session": request.session})

@router.post("/execute-command", response_class=HTMLResponse)
async def execute_live_command(request: Request, command: str = Form(...)):
    if not request.session.get("connected"):
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": "Session expirée", "session": request.session})
    try:
        s = request.session
        with ssh_service.connect(s["hostname"], s["username"], s["password"], s["port"]) as client:
            output = ssh_service.execute_whitelisted_command(client, s["username"], s["hostname"], command, s["os_type"])
        return templates.TemplateResponse(request=request, name="index.html", context={
            "live_output": output, "last_command": command, "session": s
        })
    except Exception as e:
        return templates.TemplateResponse(request=request, name="index.html", context={"error_message": str(e), "session": request.session})