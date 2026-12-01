"""'Possible cause / possible solution' for one event.

Order: 1) built-in knowledge base  2) cached AI answer  3) ask the AI the
admin turned on (any supported AI API key) and cache the answer
4) general guidance for the log category.
The AI only receives the event's source, code, level, category and message
(trimmed) - never device names, IPs or the owner's identity.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Dict, List, Optional, Tuple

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


# ------------------------------------------------------------ AI services
# The admin only pastes an API key. The start of the key tells which service it
# probably belongs to; the server then asks that service for its model list
# (this also proves the key works) and picks a small, cheap chat model.
# Claude and Gemini use their own APIs (Gemini's native API accepts both the
# older AIza... keys and the newer AQ... keys); every other service speaks the
# OpenAI "chat completions" format.
SERVICES: Dict[str, Dict] = {
    "claude":     {"name": "Claude (Anthropic)", "url": None,
                   "prefer": ["claude-haiku-5-5", "haiku"]},
    "openai":     {"name": "OpenAI", "url": "https://api.openai.com/v1",
                   "prefer": ["gpt-5-mini", "gpt-4.1-mini", "gpt-4o-mini", "mini"]},
    "gemini":     {"name": "Google Gemini", "url": "https://generativelanguage.googleapis.com/v1beta",
                   "prefer": ["flash"]},
    "groq":       {"name": "Groq", "url": "https://api.groq.com/openai/v1",
                   "prefer": ["llama-3.3-70b-versatile", "llama"]},
    "openrouter": {"name": "OpenRouter", "url": "https://openrouter.ai/api/v1",
                   "prefer": ["openai/gpt-4o-mini", "mini"]},
    "xai":        {"name": "xAI Grok", "url": "https://api.x.ai/v1", "prefer": ["mini", "grok"]},
    "deepseek":   {"name": "DeepSeek", "url": "https://api.deepseek.com/v1", "prefer": ["deepseek-chat"]},
    "mistral":    {"name": "Mistral", "url": "https://api.mistral.ai/v1",
                   "prefer": ["mistral-small-latest", "small"]},
}

# key prefix -> services to try, most likely first (checked in this order)
KEY_PREFIXES = [("sk-ant-", ["claude"]), ("sk-or-", ["openrouter"]), ("gsk_", ["groq"]),
                ("xai-", ["xai"]), ("AIza", ["gemini"]), ("AQ.", ["gemini"]), ("sk-", ["openai", "deepseek"])]
NO_PREFIX = ["mistral", "openai", "deepseek"]

# models that cannot answer a chat message
NOT_CHAT = re.compile(r"embed|tts|whisper|audio|realtime|transcribe|image|dall-e|moderation|"
                      r"guard|search|vision-only|instruct-only|codex|computer", re.I)

JSON_HINT = ('\nReply with JSON only, exactly in this form: '
             '{"cause": "one or two sentences", "solution": ["step 1", "step 2"]}')


class KeyRejected(AIError):
    """The service answered, but said the key is not valid for it."""


class ModelGone(AIError):
    """The service no longer offers the saved model (e.g. retired for new users)."""


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):     # never send the key to another address
        return None


_opener = urllib.request.build_opener(_NoRedirect)


def _http(url: str, key: str, body: Optional[dict] = None, timeout: int = AI_TIMEOUT,
          google: bool = False) -> dict:
    # Google takes the key in its own header; everyone else uses "Bearer"
    auth = {"x-goog-api-key": key} if google else {"Authorization": f"Bearer {key}"}
    req = urllib.request.Request(url, data=json.dumps(body).encode() if body is not None else None,
                                 method="POST" if body is not None else "GET",
                                 headers={**auth, "Accept": "application/json",
                                          "Content-Type": "application/json",
                                          "User-Agent": "EventLogServer"})
    for attempt in (1, 2):
        try:
            with _opener.open(req, timeout=timeout) as resp:
                return json.loads(resp.read())
        except urllib.error.HTTPError as exc:
            raw = exc.read()[:2000].decode(errors="replace")
            # Google answers a bad key with HTTP 400 API_KEY_INVALID instead of 401
            if exc.code in (401, 403) or (exc.code == 400 and "API_KEY_INVALID" in raw):
                raise KeyRejected(f"key not accepted (HTTP {exc.code})")
            detail = _error_text(raw)
            if exc.code == 404:
                raise ModelGone(f"HTTP 404: {detail}")
            if exc.code in (429, 500, 502, 503, 529) and attempt == 1:
                time.sleep(3)                       # busy: wait a moment and try once more
                continue
            if exc.code in (429, 503, 529):
                raise AIError(f"the service is busy or the usage limit was reached (HTTP {exc.code}): {detail}")
            raise AIError(f"HTTP {exc.code}: {detail}")
        except (urllib.error.URLError, TimeoutError) as exc:
            raise AIError(f"cannot reach the service: {getattr(exc, 'reason', exc)}")
        except ValueError:
            raise AIError("the service sent an answer that is not JSON")
    raise AIError("no answer from the service")


def _error_text(raw: str) -> str:
    """The 'message' of a JSON error answer, else the start of the raw text."""
    try:
        err = json.loads(raw).get("error")
        msg = err.get("message") if isinstance(err, dict) else err
        if msg:
            return str(msg)[:300]
    except (ValueError, AttributeError):
        pass
    return raw[:200]


def _anthropic():
    try:
        import anthropic
        return anthropic
    except ImportError:
        raise AIError("The 'anthropic' package is not installed on the server (pip install anthropic)")


def list_models(service: str, key: str) -> List[str]:
    """Model ids the key can use. Raises KeyRejected if the key is not for this service."""
    if service == "claude":
        anthropic = _anthropic()
        client = anthropic.Anthropic(api_key=key, timeout=30, max_retries=1)
        try:
            return [m.id for m in client.models.list(limit=100)]
        except (anthropic.AuthenticationError, anthropic.PermissionDeniedError):
            raise KeyRejected("key not accepted")
        except anthropic.APIConnectionError:
            raise AIError("cannot reach the Claude API (network)")
        except anthropic.APIStatusError as exc:
            raise AIError(f"Claude API error {exc.status_code}")
    if service == "gemini":
        data = _http(SERVICES[service]["url"] + "/models?pageSize=1000", key, timeout=30, google=True)
        return [str(m["name"]).removeprefix("models/") for m in data.get("models", [])
                if m.get("name") and "generateContent" in m.get("supportedGenerationMethods", [])]
    data = _http(SERVICES[service]["url"] + "/models", key, timeout=30)
    return [str(m.get("id", "")).removeprefix("models/") for m in data.get("data", []) if m.get("id")]


def _newness(model_id: str) -> tuple:
    """Sort key: full models before lite/nano ones, then by version numbers
    (gemini-3.8-flash is newer than gemini-2.5-flash)."""
    small = bool(re.search(r"lite|nano", model_id))
    return (not small, tuple(float(n) for n in re.findall(r"\d+(?:\.\d+)?", model_id)), model_id)


def pick_model(service: str, ids: List[str]) -> str:
    """The first preferred model the key can use. A preference is an exact id or
    a word in the id; for words the newest stable id wins."""
    chat = [i for i in ids if not NOT_CHAT.search(i)] or ids
    for want in SERVICES[service]["prefer"]:
        if want in chat:
            return want
        hits = [i for i in chat if want in i.lower()]
        stable = [i for i in hits if not re.search(r"preview|exp|beta|:free", i)] or hits
        if stable:
            return max(stable, key=_newness)
    if not chat:
        raise AIError("this key cannot use any chat model")
    return sorted(chat)[0]


def choose_model(service: str, ids: List[str], model: str = "") -> str:
    """The admin's model if this key can use it, otherwise AIError; empty = automatic."""
    model = model.strip().removeprefix("models/")
    if not model:
        return pick_model(service, ids)
    if model in ids:
        return model
    chat = sorted((i for i in ids if not NOT_CHAT.search(i)), key=_newness, reverse=True)
    raise AIError(f"{SERVICES[service]['name']} has no model called '{model}' for this key. "
                  f"Some it offers: {', '.join(chat[:8]) or 'none'}")


def detect_service(key: str, model: str = "") -> Tuple[str, str]:
    """(service, model) for an API key, or AIError if no supported service accepts it.
    `model` is the admin's choice; empty means pick a suitable one automatically."""
    candidates = next((svcs for prefix, svcs in KEY_PREFIXES if key.startswith(prefix)), NO_PREFIX)
    problems = []
    for service in candidates:
        try:
            ids = list_models(service, key)
        except KeyRejected:
            continue
        except AIError as exc:
            problems.append(f"{SERVICES[service]['name']}: {exc}")
            continue
        return service, choose_model(service, ids, model)
    if problems:
        raise AIError("Could not check the key - " + "; ".join(problems))
    raise AIError("None of the supported AI services accepted this key. Check that it was copied completely.")


def _parse_json(text: str) -> Dict:
    """The answer as a dict; tolerates ```json fences or text around the JSON."""
    start, end = text.find("{"), text.rfind("}")
    if start < 0 or end < start:
        raise AIError("The AI did not answer in the expected format")
    try:
        return _clean(json.loads(text[start:end + 1]))
    except ValueError:
        raise AIError("The AI did not answer in the expected format")


def ask_compatible(db: Session, text: str) -> Dict:
    """Any service with an OpenAI-compatible chat API."""
    svc = SERVICES[store.get(db, "ai_service")]
    body = {"model": store.get(db, "ai_model"), "temperature": 0.2,
            "response_format": {"type": "json_object"},
            "messages": [{"role": "system", "content": SYSTEM_PROMPT + JSON_HINT},
                         {"role": "user", "content": text}]}
    url, key = svc["url"] + "/chat/completions", store.get(db, "ai_api_key")
    try:
        reply = _http(url, key, body)
    except KeyRejected:
        raise AIError(f"{svc['name']} no longer accepts the saved API key")
    except ModelGone:
        raise
    except AIError as exc:
        if "HTTP 400" not in str(exc):
            raise AIError(f"{svc['name']}: {exc}")
        body.pop("response_format")              # some models do not support JSON mode
        try:
            reply = _http(url, key, body)
        except ModelGone:
            raise
        except AIError as exc2:
            raise AIError(f"{svc['name']}: {exc2}")
    try:
        return _parse_json(reply["choices"][0]["message"]["content"] or "")
    except (KeyError, IndexError, TypeError):
        raise AIError(f"Unexpected answer from {svc['name']}")


def ask_gemini(db: Session, text: str) -> Dict:
    """Google Gemini through its own generateContent API."""
    model = urllib.parse.quote(store.get(db, "ai_model"), safe="")
    url = f"{SERVICES['gemini']['url']}/models/{model}:generateContent"
    body = {"systemInstruction": {"parts": [{"text": SYSTEM_PROMPT + JSON_HINT}]},
            "contents": [{"role": "user", "parts": [{"text": text}]}],
            "generationConfig": {"temperature": 0.2, "responseMimeType": "application/json"}}
    try:
        reply = _http(url, store.get(db, "ai_api_key"), body, google=True)
    except KeyRejected:
        raise AIError("Google Gemini no longer accepts the saved API key")
    except ModelGone:
        raise
    except AIError as exc:
        raise AIError(f"Google Gemini: {exc}")
    try:
        parts = reply["candidates"][0]["content"]["parts"]
    except (KeyError, IndexError, TypeError):
        reason = (reply.get("promptFeedback") or {}).get("blockReason") if isinstance(reply, dict) else None
        raise AIError(f"Google Gemini gave no answer{' (' + reason + ')' if reason else ''}")
    return _parse_json("".join(p.get("text", "") for p in parts if not p.get("thought")))


def ask_claude(db: Session, text: str) -> Dict:
    anthropic = _anthropic()
    client = anthropic.Anthropic(api_key=store.get(db, "ai_api_key"), timeout=AI_TIMEOUT, max_retries=1)
    try:
        resp = client.messages.create(
            model=store.get(db, "ai_model"),
            max_tokens=2048,
            system=SYSTEM_PROMPT,
            output_config={"effort": "low", "format": {"type": "json_schema", "schema": SCHEMA}},
            messages=[{"role": "user", "content": text}],
        )
    except anthropic.AuthenticationError:
        raise AIError("Claude rejected the API key")
    except anthropic.RateLimitError:
        raise AIError("Claude rate limit reached - try again later")
    except anthropic.NotFoundError as exc:
        raise ModelGone(f"Claude: {exc.message}")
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


def ai_ready(db: Session) -> bool:
    return (store.get(db, "ai_enabled") == "1" and bool(store.get(db, "ai_api_key"))
            and store.get(db, "ai_service") in SERVICES)


def ask(db: Session, text: str) -> Dict:
    try:
        return _ask_once(db, text)
    except ModelGone as exc:
        raise AIError(f"{describe(db)}: this model is not available ({exc}). "
                      "Enter another AI model in Settings.")


def _ask_once(db: Session, text: str) -> Dict:
    service = store.get(db, "ai_service")
    if service == "claude":
        return ask_claude(db, text)
    if service == "gemini":
        return ask_gemini(db, text)
    return ask_compatible(db, text)


def describe(db: Session) -> str:
    """e.g. 'OpenAI / gpt-4o-mini' (shown in labels and on the Settings page)."""
    svc = SERVICES.get(store.get(db, "ai_service"))
    return f"{svc['name']} / {store.get(db, 'ai_model')}" if svc else ""


def test_provider(db: Session) -> str:
    """Used by the admin Settings 'Test' button."""
    if store.get(db, "ai_enabled") != "1":
        raise AIError("AI is turned off")
    if not ai_ready(db):
        raise AIError("No working API key is saved")
    sample = Event(source="Service Control Manager", code="7034", level="Error", category="System",
                   log_name="System", description="The Print Spooler service terminated unexpectedly. "
                   "It has done this 3 time(s).")
    out = ask(db, _event_text("Windows", sample))
    return f"{describe(db)} answered: {out['cause']}"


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

    note = ""
    if use_ai and ai_ready(db):
        try:
            out = ask(db, _event_text(platform, e))
            model = store.get(db, "ai_model")
            db.merge(Explanation(key=key, origin="ai", model=model, cause=out["cause"],
                                 solution=out["solution"]))
            db.commit()
            return {"origin": "ai", "label": f"AI-suggested ({model})", **out}
        except AIError as exc:
            log.warning("AI explanation failed: %s", exc)
            note = "The AI assistant is not available right now; showing general guidance."
    elif not ai_ready(db):
        note = "This event is not in the knowledge base and AI suggestions are turned off by the administrator."

    cause, steps = knowledge.general(e.category)
    return {"origin": "general", "label": "General guidance", "cause": cause, "solution": steps,
            "note": note}
