"""Configuration management for the Smart Airport Cyber-Physical Security Framework."""

from pathlib import Path
from functools import lru_cache
from pydantic_settings import BaseSettings, SettingsConfigDict


BASE_DIR = Path(__file__).resolve().parent.parent


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env file."""

    model_config = SettingsConfigDict(
        env_file=str(BASE_DIR / ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    APP_NAME: str = "Smart Airport Risk-Adaptive HITL AI Security Framework"
    APP_VERSION: str = "1.0.0"
    APP_ENV: str = "development"

    # Database: PostgreSQL primary, SQLite fallback
    DATABASE_URL: str = f"sqlite:///{(BASE_DIR / 'smart_airport_security.db').as_posix()}"
    AUTO_FALLBACK_TO_SQLITE: bool = True
    SQLITE_FALLBACK_URL: str = f"sqlite:///{(BASE_DIR / 'smart_airport_security.db').as_posix()}"

    # JWT Security
    JWT_SECRET_KEY: str = "smart-airport-dev-secret-key-change-before-production-2026"
    JWT_ALGORITHM: str = "HS256"
    JWT_ACCESS_TOKEN_EXPIRE_MINUTES: int = 480

    # Server
    BACKEND_HOST: str = "127.0.0.1"
    BACKEND_PORT: int = 8000
    BACKEND_API_URL: str = "http://127.0.0.1:8000"
    STREAMLIT_PORT: int = 8501

    # Safety & Simulation Guardrail
    SIMULATION_ONLY_MODE: bool = True
    DEFAULT_RANDOM_SEED: int = 42

    # Default Risk & Harness Thresholds
    LOW_RISK_THRESHOLD: float = 0.35
    HIGH_RISK_THRESHOLD: float = 0.70
    MIN_CONFIDENCE_THRESHOLD: float = 0.60

    # Directory Paths
    DATA_RAW_DIR: Path = BASE_DIR / "data" / "raw"
    DATA_PROCESSED_DIR: Path = BASE_DIR / "data" / "processed"
    DATA_SCENARIOS_DIR: Path = BASE_DIR / "data" / "scenarios"
    SAVED_MODELS_DIR: Path = BASE_DIR / "ml" / "saved_models"
    REPORTS_DIR: Path = BASE_DIR / "reports"
    REPORTS_GRAPHS_DIR: Path = BASE_DIR / "reports" / "graphs"
    REPORTS_METRICS_DIR: Path = BASE_DIR / "reports" / "metrics"
    REPORTS_EXPERIMENTS_DIR: Path = BASE_DIR / "reports" / "experiments"

    def ensure_directories(self) -> None:
        """Create required runtime directories if they do not exist."""
        for directory in [
            self.DATA_RAW_DIR,
            self.DATA_PROCESSED_DIR,
            self.DATA_SCENARIOS_DIR,
            self.SAVED_MODELS_DIR,
            self.REPORTS_DIR,
            self.REPORTS_GRAPHS_DIR,
            self.REPORTS_METRICS_DIR,
            self.REPORTS_EXPERIMENTS_DIR,
        ]:
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache()
def get_settings() -> Settings:
    settings = Settings()
    settings.ensure_directories()
    return settings
