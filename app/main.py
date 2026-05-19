import os
import sys
import logging

from contextlib import asynccontextmanager
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

# Import de la configuration de la BDD pour forcer la création des tables si nécessaire
from app.core.database import Base, engine
from app.api.v1 import ssh_routes, admin_routes, auth_routes

load_dotenv()

# Configuration fine des Loggers (Standard + Audit)
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

# Vérification stricte de la SECRET_KEY (Indispensable pour nos futurs Tokens/Chiffrements)
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY or SECRET_KEY == "dev-secret-key":
    if os.getenv("ENV") == "production":
        logger.critical("SECRET_KEY non configurée ou non sécurisée en Production ! Arrêt immédiat.")
        sys.exit(1)
    else:
        logger.warning("Utilisation d'une SECRET_KEY non sécurisée pour le développement local.")
        SECRET_KEY = "dev-secret-key-insecure-only-for-local"

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Action au démarrage : On s'assure que les tables MySQL existent
    logger.info("Vérification et création des tables de la base de données...")
    Base.metadata.create_all(bind=engine)
    yield
    # Action à l'extinction
    logger.info("Arrêt de l'application MyAdmin.")

app = FastAPI(
    title="MyAdmin API",
    description="API d'administration système sécurisée par SSH.",
    version="1.0.0",
    lifespan=lifespan
)

# Configuration des CORS (Essentiel si une interface web externe doit consommer l'API)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # À restreindre en production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configuration des fichiers statiques (pour une future interface web intégrée)
if os.path.exists("app/static"):
    app.mount("/static", StaticFiles(directory="app/static"), name="static")

# Inclusion des routeurs selon la convention app/api/v1/
app.include_router(auth_routes.router, prefix="/api/v1/auth", tags=["Authentication"])
app.include_router(ssh_routes.router, prefix="/api/v1/ssh", tags=["SSH Operations"])
app.include_router(admin_routes.router, prefix="/api/v1/admin", tags=["Admin Management"])

@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "ok", "environment": os.getenv("ENV", "development")}