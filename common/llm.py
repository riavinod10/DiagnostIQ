import hashlib
import json
import os
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT / "samples" / "llm_cache"


def _load_env():
    env_file = ROOT / ".env"
    if not env_file.exists():
        return
    for line in env_file.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


_load_env()


class LLMError(RuntimeError):
    pass


def _cache_path(system, prompt):
    digest = hashlib.sha256((system + "\n---\n" + prompt).encode("utf-8")).hexdigest()[:16]
    return CACHE_DIR / f"{digest}.json"


def _post(url, payload, headers, timeout):
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=data, headers={"Content-Type": "application/json",
                                                          "User-Agent": "DiagnostIQ/1.0", **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        raise LLMError(f"HTTP {e.code} from {url}: {e.read().decode('utf-8', 'replace')[:300]}") from e
    except urllib.error.URLError as e:
        raise LLMError(f"Cannot reach {url}: {e.reason}") from e
    except (TimeoutError, OSError) as e:
        raise LLMError(f"No answer from {url} within {timeout} s") from e


def _messages(system, prompt):
    msgs = []
    if system:
        msgs.append({"role": "system", "content": system})
    msgs.append({"role": "user", "content": prompt})
    return msgs


def _ask_ollama(system, prompt, timeout):
    host = os.getenv("OLLAMA_HOST", "http://localhost:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "qwen2.5:7b")
    body = {"model": model, "messages": _messages(system, prompt), "stream": False, "options": {"temperature": 0.2}}
    out = _post(f"{host}/api/chat", body, {}, timeout)
    return out["message"]["content"]


def _ask_api(system, prompt, timeout):
    base = os.getenv("LLM_API_BASE", "").rstrip("/")
    key = os.getenv("LLM_API_KEY", "")
    model = os.getenv("LLM_MODEL", "")
    if not (base and key and model):
        raise LLMError("LLM_PROVIDER=api needs LLM_API_BASE, LLM_API_KEY and LLM_MODEL")
    body = {"model": model, "messages": _messages(system, prompt), "temperature": 0.2}
    last = None
    for _ in range(2):
        try:
            out = _post(f"{base}/chat/completions", body, {"Authorization": f"Bearer {key}"}, min(timeout, 60))
            break
        except LLMError as e:
            last = e
            if str(e).startswith("HTTP 4"):
                raise
    else:
        raise last
    return out["choices"][0]["message"]["content"]


def _read_cache(system, prompt):
    path = _cache_path(system, prompt)
    if path.exists():
        return json.loads(path.read_text(encoding="utf-8"))["response"]
    return None


def _write_cache(system, prompt, response, provider):
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    record = {"provider": provider, "system": system, "prompt": prompt, "response": response}
    _cache_path(system, prompt).write_text(json.dumps(record, indent=2), encoding="utf-8")


def ask(prompt, system="", timeout=300):
    provider = os.getenv("LLM_PROVIDER", "ollama").lower()
    if provider == "cached":
        cached = _read_cache(system, prompt)
        if cached is None:
            raise LLMError("No cached response for this prompt; run once with ollama or api first")
        return cached
    if provider == "ollama":
        response = _ask_ollama(system, prompt, timeout)
    elif provider == "api":
        response = _ask_api(system, prompt, timeout)
    else:
        raise LLMError(f"Unknown LLM_PROVIDER '{provider}'")
    _write_cache(system, prompt, response, provider)
    return response


def ask_or_fallback(prompt, system="", fallback="AI analysis unavailable.", timeout=300):
    try:
        return ask(prompt, system, timeout)
    except LLMError as e:
        cached = _read_cache(system, prompt)
        return cached if cached is not None else f"{fallback} ({e})"


if __name__ == "__main__":
    print(f"Provider: {os.getenv('LLM_PROVIDER', 'ollama')}")
    print(ask("Reply with exactly: DiagnostIQ LLM OK"))
