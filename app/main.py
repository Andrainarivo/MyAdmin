import os
import sys
import logging

from contextlib import asynccontextmanager
from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from app.config.database import Base, engine
from app.api.v1 import ssh_routes, admin_routes, auth_routes
from app.config.logger import setup_logging


load_dotenv()

# Configuration fine des Loggers (Standard + Audit)
setup_logging()
logger = logging.getLogger(__name__)

# Vérification stricte de la SECRET_KEY (pour les sessions, tokens)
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

# Configuration des CORS ( pour une interface web externe qui doit consommer l'API)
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

# Inclusion des routeurs
app.include_router(auth_routes.router, prefix="/api/v1/auth", tags=["Authentication"])
app.include_router(ssh_routes.router, prefix="/api/v1/ssh", tags=["SSH Operations"])
app.include_router(admin_routes.router, prefix="/api/v1/admin", tags=["Admin Management"])

@app.get("/health", tags=["Health"])
def health_check():
    return {"status": "running", "environment": os.getenv("ENV", "development")}

@app.get("/version", tags=["Version"])
def version():
    return {"version": "1.0.0", "description": "MyAdmin API - Administration système sécurisée par SSH."}

@app.get("/", tags=["Root"])
def root():
    return {"message": "Bienvenue sur l'API MyAdmin. Consultez /docs pour la documentation interactive."}