"""Ask a local Ollama model about one warning."""
import time
from datetime import datetime, timezone

import httpx

from . import config, contexts, prompt


class ModelError(Exception):
    pass


def models():
    """Installed models that run on this computer. Ollama cloud models are left
    out, because they would send the submitted code elsewhere."""
    try:
        reply = httpx.get(config.OLLAMA_URL + "/api/tags", timeout=3, trust_env=False)
        reply.raise_for_status()
        found = reply.json().get("models", [])
    except (httpx.HTTPError, ValueError):
        return []
    return [m["name"] for m in found if not m.get("remote_host") and "cloud" not in m["name"].split(":")[-1]
            and "embed" not in m["name"]]


def pick(requested, installed):
    if not installed:
        raise ModelError("No local model is ready. Start Ollama and pull a model, for example: "
                         "ollama pull qwen3.5:9b")
    wanted = requested or config.MODEL
    if not wanted:
        return installed[0]
    if wanted not in installed:
        raise ModelError(f"The model {wanted} is not installed in Ollama.")
    return wanted


def run(finding, condition, model=None):
    model = pick(model, models())
    examples = contexts.choose(finding, condition)
    messages = [{"role": "user", "content": prompt.build(finding, examples)}]
    body = {
        "model": model, "messages": messages, "stream": False, "think": False, "format": prompt.SCHEMA,
        "keep_alive": "30m",  # loading the model again can take over a minute
        "truncate": False,  # an over-long prompt must fail, not be cut silently
        "options": {"temperature": config.TEMPERATURE, "seed": config.SEED,
                    "num_ctx": config.NUM_CTX, "num_predict": config.NUM_PREDICT},
    }
    began = time.monotonic()
    try:
        reply = httpx.post(config.OLLAMA_URL + "/api/chat", json=body,
                           timeout=config.MODEL_TIMEOUT, trust_env=False)
    except httpx.TimeoutException:
        raise ModelError("The model took longer than five minutes. Try a smaller model.") from None
    except httpx.HTTPError:
        raise ModelError("The connection to Ollama was lost.") from None
    if reply.status_code != 200:
        try:
            detail = reply.json().get("error", "")
        except ValueError:
            detail = reply.text
        raise ModelError("Ollama returned an error: " + str(detail)[:300])
    data = reply.json()
    result = prompt.parse(data["message"]["content"], finding["function"])
    return {**result, "condition": condition, "model": model,
            "seconds": round(time.monotonic() - began, 1),
            "prompt_tokens": data.get("prompt_eval_count"),
            "created": datetime.now(timezone.utc).isoformat(timespec="seconds")}
