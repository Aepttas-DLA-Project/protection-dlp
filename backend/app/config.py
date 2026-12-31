import os
from pathlib import Path
from typing import List
from dotenv import load_dotenv

_BACKEND_DIR = Path(__file__).resolve().parents[1]
_ROOT_DIR = _BACKEND_DIR.parent
load_dotenv(_BACKEND_DIR / ".env", override=False)
load_dotenv(_ROOT_DIR / ".env", override=False)

class AppConfig:
    def __init__(self):
        # Fallbacks are empty lists if not set in environment or database.
        # This replaces the hardcoded mock lists.
        
        # Cloud/CASB Trusted Domains
        env_domains = os.getenv("TRUSTED_DOMAINS", "")
        self.trusted_domains: List[str] = [d.strip() for d in env_domains.split(",")] if env_domains else []
        
        # Email Internal Domains
        env_internal = os.getenv("INTERNAL_DOMAINS", "")
        self.internal_domains: List[str] = [d.strip() for d in env_internal.split(",")] if env_internal else []
        
        # Email Authorized Recipients
        env_recipients = os.getenv("AUTHORIZED_RECIPIENTS", "")
        self.authorized_recipients: List[str] = [d.strip() for d in env_recipients.split(",")] if env_recipients else []
        
        # Mobile Managed Apps
        env_apps = os.getenv("MANAGED_APPS", "")
        self.managed_apps: List[str] = [d.strip() for d in env_apps.split(",")] if env_apps else []

config = AppConfig()
