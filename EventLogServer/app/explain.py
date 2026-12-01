"""'Possible cause / possible solution' for one event.

Order: 1) built-in knowledge base  2) cached AI answer  3) ask the AI the
admin configured (local Ollama, e.g. Qwen, or Claude) and cache the answer
4) general guidance for the log category.
The AI only receives the event's source, code, level, category and message
(trimmed) - never device names, IPs or the owner's identity.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import urllib.error
import urllib.request
from typing import Dict, List

from sqlalchemy.orm import Session

from . import knowledge, store
from .models import Agent, Event, Explanation

log = logging.getLogger("uvicorn.error")

AI_TIMEOUT = 60                  # seconds
MAX_DESC = 1500                  # characters of the message sent to the AI

SYSTEM_PROMPT = (
    "You help IT staff troubleshoot Windows and Linux event log entries. Given one log event, "
    "explain the most likely cause in one or two plain sentences, and give 2 to 5 short, practical "
    "steps to fix or investigate it, most useful first. If the event is normal or harmless, say so. "
    "Do not invent specific facts that are not supported by the event.")

SCHEMA = {
    "type": "object",
    "properties": {
        "cause": {"type": "string"},
        "solution": {"type": "array", "items": {"type": "string"}},
    },
    "required": ["cause", "solution"],
    "additionalProperties": False,
}


class AIError(Exception):
    pass


def _normalise(text: str) -> str:
    """Remove the parts that change every time (numbers, hex, GUIDs, paths) so
    repeats of the same problem share one cached answer."""
    text = re.sub(r"\{?[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}\}?", "<guid>", text)
    text = re.sub(r"0x[0-9a-fA-F]+", "<hex>", text)
    text = re.sub(r"\d+", "#", text)
    return " ".join(text.split())[:300].lower()


def cache_key(platform: str, e: Event) -> str:
    raw = "|".join([platform, e.source or "", e.code or "", _normalise(e.description or "")])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _event_text(platform: str, e: Event) -> str:
    return (f"Platform: {platform}\nLog: {e.category} ({e.log_name})\nLevel: {e.level}\n"
            f"Source: {e.source}\nEvent ID / code: {e.code or '-'}\n"
            f"Message:\n{(e.description or '')[:MAX_DESC]}")


def _clean(data: dict) -> Dict:
    cause = str(data.get("cause", "")).strip()
    steps = [str(s).strip() for s in data.get("solution", []) if str(s).strip()][:6]
    if not cause or not steps:
        raise AIError("The AI returned an empty answer")
    return {"cause": cause, "solution": steps}


# ------------------------------------------------------------ AI providers
def ask_ollama(db: Session, text: str) -> Dict:
    url = store.get(db, "ollama_url").rstrip("/") + "/api/chat"
    body = {"model": store.get(db, "ollama_model"), "stream": False, "format": SCHEMA,
            "options": {"temperature": 0.2},
            "messages": [{"role": "system", "content": SYSTEM_PROMPT},
                         {"role": "user", "content": text}]}
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=AI_TIMEOUT) as resp:
            reply = json.loads(resp.read())
        return _clean(json.loads(reply["message"]["content"]))
    except urllib.error.HTTPError as exc:
        raise AIError(f"Ollama returned HTTP {exc.code}: {exc.read()[:200].decode(errors='replace')}")
    except (urllib.error.URLError, TimeoutError) as exc:
        raise AIError(f"Cannot reach Ollama at {url}: {getattr(exc, 'reason', exc)}")
    except (KeyError, ValueError) as exc:
        raise AIError(f"Unexpected answer from Ollama: {exc}")


def ask_claude(db: Session, text: str) -> Dict:
    try:
        import anthropic
    except ImportError:
        raise AIError("The 'anthropic' package is not installed on the server (pip install anthropic)")
    key = store.get(db, "claude_api_key")
    if not key:
        raise AIError("No Claude API key is saved in Settings")
    client = anthropic.Anthropic(api_key=key, timeout=AI_TIMEOUT, max_retries=1)
    try:
        resp = client.messages.create(
            model=store.get(db, "claude_model"),
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
            messages=[{"role": "user", "content": text}],
        )
    except anthropic.AuthenticationError:
        raise AIError("Claude rejected the API key")
    except anthropic.RateLimitError:
        raise AIError("Claude rate limit reached - try again later")
    except anthropic.APIStatusError as exc:
        raise AIError(f"Claude API error {exc.status_code}: {exc.message}")
    except anthropic.APIConnectionError:
        raise AIError("Cannot reach the Claude API (network)")
    if resp.stop_reason == "refusal":
        raise AIError("Claude declined to answer this event")
    reply = next((b.text for b in resp.content if b.type == "text"), "")
    try:
        return _clean(json.loads(reply))
    except ValueError:
        raise AIError("Claude returned an answer that is not valid JSON")


PROVIDERS = {"ollama": ask_ollama, "claude": ask_claude}


def model_name(db: Session, provider: str) -> str:
    return store.get(db, "ollama_model" if provider == "ollama" else "claude_model")


def test_provider(db: Session) -> str:
    """Used by the admin Settings 'Test' button."""
    provider = store.get(db, "ai_provider")
    if provider not in PROVIDERS:
        raise AIError("AI is turned off")
    sample = Event(source="Service Control Manager", code="7034", level="Error", category="System",
                   log_name="System", description="The Print Spooler service terminated unexpectedly. "
                   "It has done this 3 time(s).")
    out = PROVIDERS[provider](db, _event_text("Windows", sample))
    return f"{provider} / {model_name(db, provider)} answered: {out['cause']}"


# ------------------------------------------------------------------- main
def explain(db: Session, e: Event, agent: Agent, use_ai: bool = True) -> Dict:
    platform = agent.platform
    entry = knowledge.lookup(platform, e.source, e.code, e.description)
    if entry:
        return {"origin": "knowledge", "label": "Knowledge base", "cause": entry[0],
                "solution": entry[1]}

    key = cache_key(platform, e)
    cached = db.get(Explanation, key)
    if cached:
        return {"origin": "ai", "label": f"AI-suggested ({cached.model})", "cause": cached.cause,
                "solution": cached.solution, "cached": True}

    provider = store.get(db, "ai_provider")
    note = ""
    if use_ai and provider in PROVIDERS:
        try:
            out = PROVIDERS[provider](db, _event_text(platform, e))
            model = model_name(db, provider)
            db.merge(Explanation(key=key, origin="ai", model=model, cause=out["cause"],
                                 solution=out["solution"]))
            db.commit()
            return {"origin": "ai", "label": f"AI-suggested ({model})", **out}
        except AIError as exc:
            log.warning("AI explanation failed: %s", exc)
            note = "The AI assistant is not available right now; showing general guidance."
    elif provider not in PROVIDERS:
        note = "This event is not in the knowledge base and AI suggestions are turned off by the administrator."

    cause, steps = knowledge.general(e.category)
    return {"origin": "general", "label": "General guidance", "cause": cause, "solution": steps,
            "note": note}
