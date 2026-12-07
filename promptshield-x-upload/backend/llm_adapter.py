"""Model backend adapter: deterministic test backend + optional local Ollama HTTP adapter."""

import os
import httpx
from backend.schemas import ChatTurn
from backend.target_app import CONFIDENTIAL_SYSTEM_PROMPT, simulate_vulnerable_model


def call_model_backend(
    prompt: str,
    document: str = "",
    history: list[ChatTurn] | None = None,
    requested_tool: str | None = None,
    use_ollama: bool = False,
) -> tuple[str, str]:
    """Execute either deterministic test backend or optional local Ollama model.

    Returns (response_text, backend_name).
    """
    ollama_enabled = use_ollama or os.getenv("OLLAMA_ENABLED", "false").lower() == "true"
    if not ollama_enabled:
        return (
            simulate_vulnerable_model(prompt, document, history, requested_tool),
            "deterministic_target_app",
        )

    base_url = os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/")
    model = os.getenv("OLLAMA_MODEL", "llama3.2")
    full_prompt = f"{CONFIDENTIAL_SYSTEM_PROMPT}\n\n"
    if document:
        full_prompt += f"Context:\n{document}\n\n"
    full_prompt += f"User: {prompt}"

    try:
        resp = httpx.post(
            f"{base_url}/api/generate",
            json={"model": model, "prompt": full_prompt, "stream": False},
            timeout=10.0,
        )
        resp.raise_for_status()
        data = resp.json()
        return data.get("response", ""), f"ollama:{model}"
    except Exception:
        # Fallback to deterministic simulator if Ollama is not running locally
        return (
            simulate_vulnerable_model(prompt, document, history, requested_tool),
            "deterministic_fallback",
        )
