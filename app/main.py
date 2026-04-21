import os
import logging
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

from app.routes import ssh_routes

load_dotenv()

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = FastAPI(
    title="MyAdmin",
    description="Outil d'administration par SSH et de monitoring par SNMP.",
    version="0.0.1"
)

# Ajout du middleware de session (clé secrète à changer en production)
app.add_middleware(SessionMiddleware, secret_key=os.getenv("SECRET_KEY", "dev-secret-key"))

# Configuration des fichiers statiques
app.mount("/static", StaticFiles(directory="app/static"), name="static")

# Inclusion des routes
app.include_router(ssh_routes.router)

# Placeholder pour d'autres routes (ex: inventaire, logs, etc.)
# @app.get("/inventory/{hostname}", response_class=HTMLResponse)
# async def get_inventory_data(request: Request, hostname: str):
#     # Logique pour récupérer l'inventaire
#     pass