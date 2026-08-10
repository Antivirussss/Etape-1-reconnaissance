import os
import json
import re
import requests
from config import OLLAMA_HOST, DEFAULT_MODEL, LLM_TIMEOUT, LOGS_DIR

def extract_json(text: str) -> dict:
    """Extrait un objet JSON propre depuis la réponse de l'IA."""
    if not text or text.strip() == "":
        return {}

    text = text.strip()

    # Match bloc markdown ```json ... ```
    match = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.DOTALL)
    if match:
        try:
            return json.loads(match.group(1))
        except json.JSONDecodeError:
            pass

    # Match premier '{' et dernier '}'
    start = text.find("{")
    end = text.rfind("}")

    if start == -1 or end == -1 or start >= end:
        return {}

    try:
        return json.loads(text[start:end+1])
    except json.JSONDecodeError:
        return {}

class BaseAgent:
    """Agent de base pour l'interaction avec Ollama."""

    def __init__(self, model: str = None, name: str = "base_agent"):
        self.model = model or DEFAULT_MODEL
        self.host = OLLAMA_HOST.rstrip('/')
        self.url = f"{self.host}/api/chat"
        self.name = name

    def is_ollama_ready(self) -> bool:
        try:
            res = requests.get(f"{self.host}/api/tags", timeout=3)
            return res.status_code == 200
        except Exception:
            return False

    def ask(self, system_prompt: str, user_prompt: str) -> str:
        payload = {
            "model": self.model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            "stream": False
        }

        try:
            res = requests.post(self.url, json=payload, timeout=LLM_TIMEOUT)
            res.raise_for_status()
            data = res.json()
            return data.get("message", {}).get("content", "")
        except Exception as e:
            print(f"[-] Erreur agent '{self.name}' (Ollama) : {str(e)}")
            return json.dumps({"error": str(e)})

    def run(self, system_prompt: str, user_prompt: str) -> dict:
        raw_response = self.ask(system_prompt, user_prompt)
        self.log(f"--- PROMPT ---\n{user_prompt}\n--- RESPONSE ---\n{raw_response}\n")
        return extract_json(raw_response)

    def log(self, content: str):
        os.makedirs(LOGS_DIR, exist_ok=True)
        path = os.path.join(LOGS_DIR, f"{self.name}.log")
        with open(path, "a", encoding="utf-8") as f:
            f.write(content + "\n")
