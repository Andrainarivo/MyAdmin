"""Point d'entrée de l'application FastAPI."""
from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging(settings.env)
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(title="MyAdmin", version="0.1.0", lifespan=lifespan)

    # CORS restreint à une liste explicite de domaines de confiance — pas
    # de allow_origins=["*"] combiné à allow_credentials=True comme dans
    # le code d'origine. Si CORS_ALLOWED_ORIGINS n'est pas configuré, le
    # middleware n'est même pas ajouté : refus par défaut, pas d'ouverture
    # par défaut.
    if settings.cors_allowed_origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=settings.cors_allowed_origins,
            allow_credentials=True,
            allow_methods=["*"],
            allow_headers=["*"],
        )

    app.include_router(api_router)

    @app.get("/health", tags=["meta"])
    def health() -> dict[str, str]:
        return {"status": "ok"}

    return app


app = create_app()