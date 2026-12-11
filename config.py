"""Configuration defaults and filesystem paths for AegisMesh."""

from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BASE_DIR / "data"
FRONTEND_DIR = BASE_DIR / "frontend"
DEFAULT_DB_PATH = DATA_DIR / "aegismesh.db"

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8080

APP_NAME = "AegisMesh"
APP_VERSION = "1.0.0"
