import os

BASE = os.getenv("DIQ_RELAY_BASE", "https://diagnostiq-ai.diagnostiq.workers.dev")
TOKEN = "diq-app-1"
MODEL = "openai/gpt-oss-120b"


def configured():
    return bool(BASE)


def env():
    return {"LLM_PROVIDER": "api", "LLM_API_BASE": BASE.rstrip("/") + "/v1", "LLM_API_KEY": TOKEN, "LLM_MODEL": MODEL}
