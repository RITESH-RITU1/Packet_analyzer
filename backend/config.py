import os
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent

ENGINE_PATH = Path(os.getenv("NETSENTRY_ENGINE_PATH", str(BASE_DIR / "build" / "dpi_engine"))).resolve()
RULES_CONFIG_PATH = Path(os.getenv("NETSENTRY_RULES_CONFIG", str(BASE_DIR / "config" / "netsentry_rules.conf"))).resolve()
DATA_DIR = Path(os.getenv("NETSENTRY_DATA_DIR", str(BASE_DIR / "data" / "analyses"))).resolve()
DB_PATH = Path(os.getenv("NETSENTRY_DB_PATH", str(BASE_DIR / "data" / "netsentry.db"))).resolve()

HOST = os.getenv("NETSENTRY_HOST", "127.0.0.1")
PORT = int(os.getenv("NETSENTRY_PORT", "8000"))

MAX_UPLOAD_BYTES = int(os.getenv("NETSENTRY_MAX_UPLOAD_BYTES", str(50 * 1024 * 1024)))  # 50 MiB
MAX_CONCURRENT_JOBS = int(os.getenv("NETSENTRY_MAX_CONCURRENT_JOBS", "2"))
MAX_QUEUED_JOBS = int(os.getenv("NETSENTRY_MAX_QUEUED_JOBS", "8"))
ENGINE_TIMEOUT_SECONDS = int(os.getenv("NETSENTRY_ENGINE_TIMEOUT", "60"))
MAX_STDIO_BYTES = int(os.getenv("NETSENTRY_MAX_STDIO_BYTES", str(64 * 1024)))

ALLOWED_ORIGINS = [
    o.strip()
    for o in os.getenv("NETSENTRY_ALLOWED_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000").split(",")
    if o.strip()
]
