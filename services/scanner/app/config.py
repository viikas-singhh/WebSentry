"""
Configuration settings for SECORA Scanner Service.
"""

import os
from pathlib import Path

# Auto-load .env file if present
for potential_env in [
    Path(__file__).resolve().parent.parent / ".env",
    Path(__file__).resolve().parent.parent.parent.parent / ".env",
]:
    if potential_env.exists():
        try:
            with open(potential_env, "r", encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line and not line.startswith("#") and "=" in line:
                        k, v = line.split("=", 1)
                        k = k.strip()
                        v = v.strip().strip('"').strip("'")
                        if k not in os.environ:
                            os.environ[k] = v
        except Exception:
            pass


class Settings:
    HOST: str = os.getenv("SCANNER_HOST", "0.0.0.0")
    PORT: int = int(os.getenv("SCANNER_PORT", "8000"))
    ALLOW_PRIVATE_TARGETS: bool = os.getenv("SECORA_ALLOW_PRIVATE_TARGETS", "false").lower() in ("true", "1", "yes")
    DEFAULT_TIMEOUT: float = float(os.getenv("SECORA_SCAN_TIMEOUT", "8.0"))


settings = Settings()
