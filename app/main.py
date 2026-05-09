import os
import sys
import logging
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.routes import ssh_routes

load_dotenv()

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Vérification stricte de la SECRET_KEY
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY or SECRET_KEY == "dev-secret-key":
    # En production, on arrête tout.
    if os.getenv("ENV") == "production":
        print("CRITICAL: SECRET_KEY non configurée ou non sécurisée. Arrêt du serveur.")
        sys.exit(1)
    else:
        SECRET_KEY = "dev-secret-key-insecure-only-for-local"

app = FastAPI(
    title="MyAdmin",
    description="Outil d'administration par SSH et de monitoring par SNMP.",
    version="0.0.1"
)

app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)

# Configuration des fichiers statiques
app.mount("/static", StaticFiles(directory="app/static"), name="static")

# Inclusion des routes
app.include_router(ssh_routes.router)
