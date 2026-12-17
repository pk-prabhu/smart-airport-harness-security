"""FastAPI application entrypoint for Smart Airport Risk-Adaptive HITL AI Security Framework."""

from contextlib import asynccontextmanager
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.api import auth, audit, dashboard, dataset, harness, hitl, ml, risk, simulator
from backend.config import get_settings
from backend.database import ACTIVE_DB_BACKEND, init_tables
from database.init_db import seed_defaults


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    settings.ensure_directories()
    init_tables()
    seed_defaults()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description=(
            "Risk-Adaptive Human-in-the-Loop AI Framework for Cyber-Physical Security in Smart Airports. "
            "Strictly separates ML threat detection, multi-factor risk scoring, Harness authorization, "
            "human operator HITL approval, and isolated local simulation."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=["http://localhost:8501", "http://127.0.0.1:8501"],
        allow_origin_regex=r"https://.*\.(streamlit\.app|onrender\.com)",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(auth.router)
    app.include_router(dataset.router)
    app.include_router(ml.router)
    app.include_router(risk.router)
    app.include_router(harness.router)
    app.include_router(hitl.router)
    app.include_router(simulator.router)
    app.include_router(audit.router)
    app.include_router(dashboard.router)

    @app.get("/health", tags=["Health"])
    def health_check():
        return {
            "status": "healthy",
            "app": settings.APP_NAME,
            "version": settings.APP_VERSION,
            "database_backend": ACTIVE_DB_BACKEND,
            "simulation_only_mode": settings.SIMULATION_ONLY_MODE,
        }

    return app


app = create_app()
