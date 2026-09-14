"""Agrège tous les routers de la v1 sous /api/v1."""
from fastapi import APIRouter

from app.api.v1.auth_routes import router as auth_router
from app.api.v1.host_routes import router as host_router
from app.api.v1.ssh_routes import router as ssh_router

api_router = APIRouter(prefix="/api/v1")
api_router.include_router(auth_router)
api_router.include_router(host_router)
api_router.include_router(ssh_router)