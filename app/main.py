import os
import logging
from dotenv import load_dotenv
from fastapi import FastAPI, Request, HTTPException, Form
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles

# Charger les variables d'environnement depuis .env
load_dotenv()

# Configuration du logging principal
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Initialisation
app = FastAPI(
    title="MyAdmin DevSecOps Tool",
    description="Outil d'administration et de monitoring sécurisé avec FastAPI, Paramiko et Bootstrap.",
    version="0.1.0"
)

# Configuration des templates Jinja2
templates = Jinja2Templates(directory="app/templates")

# Configuration des fichiers statiques
app.mount("/static", StaticFiles(directory="app/static"), name="static")

# Importation des services après le chargement des variables d'environnement
# pour s'assurer que les chemins de clés sont disponibles
from app.services.ssh.service import SSHService

# Initialisation du service SSH (peut être injecté via Depends pour des cas plus complexes)
ssh_service = SSHService()

@app.get("/", response_class=HTMLResponse, summary="Page d'accueil du tableau de bord")
async def read_root(request: Request):
    """
    Affiche la page d'accueil du tableau de bord.
    """
    return templates.TemplateResponse(
        request=request, 
        name="index.html", 
        context={"hardening_results": None, "error_message": None}
    )

@app.post("/scan-hardening", response_class=HTMLResponse, summary="Lance un scan de hardening SSH")
async def scan_hardening(request: Request, hostname: str = Form(...), username: str = Form(...)):
    """
    Exécute un scan de hardening sur l'hôte spécifié et affiche les résultats.
    """
    hardening_results = {}
    error_message = None
    try:
        logger.info(f"Lancement du scan de hardening pour l'hôte: {hostname} par l'utilisateur: {username}")
        # Connexion SSH et exécution des checks
        with ssh_service.connect(hostname, username) as client:
            hardening_results = ssh_service.get_hardening_status(client, username, hostname)
        logger.info(f"Scan de hardening terminé pour {hostname}.")
    except Exception as e:
        logger.error(f"Erreur lors du scan de hardening pour {hostname}: {e}", exc_info=True)
        error_message = f"Impossible de se connecter ou d'exécuter le scan sur {hostname}: {e}"

    return templates.TemplateResponse(
        request=request,
        name="index.html",
        context={
            "hardening_results": hardening_results,
            "error_message": error_message,
            "scanned_hostname": hostname,
            "scanned_username": username
        }
    )

# Placeholder pour d'autres routes (ex: inventaire, logs, etc.)
# @app.get("/inventory/{hostname}", response_class=HTMLResponse)
# async def get_inventory_data(request: Request, hostname: str):
#     # Logique pour récupérer l'inventaire
#     pass