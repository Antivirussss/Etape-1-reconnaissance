import os

# Configuration pour Etape-1-Reconnaissance (Pentesting Recon Framework)

# Ollama API Configuration
OLLAMA_HOST = os.getenv("OLLAMA_HOST", "http://localhost:11434")
DEFAULT_MODEL = os.getenv("OLLAMA_MODEL", "llama3:latest")
LLM_TIMEOUT = int(os.getenv("LLM_TIMEOUT", "180"))

# Paramètres de Reconnaissance
DEFAULT_PORTS = [21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995, 3306, 3389, 5432, 8080, 8443]
SOCKET_TIMEOUT = float(os.getenv("SOCKET_TIMEOUT", "1.5"))
HTTP_TIMEOUT = float(os.getenv("HTTP_TIMEOUT", "5.0"))

# Chemins de sortie par défaut
DEFAULT_OUTPUT_DIR = os.getenv("OUTPUT_DIR", "workspace/reports")
LOGS_DIR = os.getenv("LOGS_DIR", "logs")

# Fichiers et chemins sensibles recherchés lors de la Reconnaissance Active
SENSITIVE_PATHS = [
    ".env",
    ".git/HEAD",
    ".git/config",
    "wp-config.php",
    "config.json",
    "admin/",
    "administrator/",
    "login",
    "api/docs",
    "swagger.json",
    "openapi.json",
    "robots.txt",
    "sitemap.xml",
    "backup.sql",
    "db.sql"
]
