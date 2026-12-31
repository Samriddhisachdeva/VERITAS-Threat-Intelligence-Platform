"""One place for Gemini settings and error naming. Used by /verify and test_gemini.py."""
import os
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import errors, types

ENV_FILE = Path(__file__).resolve().parent.parent / ".env"
DEFAULT_MODEL = "gemini-3.8-flash"

MESSAGES = {
    "missing_api_key": "GEMINI_API_KEY is not set in the .env file.",
    "invalid_api_key": "Gemini rejected the API key.",
    "permission_denied": "This key or project is not allowed to make this request.",
    "model_unavailable": "The model in GEMINI_MODEL is not available to this key.",
    "quota_exceeded": "The AI service is busy or its limit was reached. Try again in a few minutes.",
    "network_dns": "Could not look up the Gemini server name (DNS). Check your internet, DNS, VPN or proxy.",
    "network_timeout": "Gemini took too long to answer.",
    "network_proxy": "The proxy blocked or broke the connection to Gemini.",
    "network_error": "Could not connect to Gemini.",
    "bad_response": "Gemini answered, but not in a form that could be read.",
    "unexpected_error": "Unexpected Gemini API error.",
}


class GeminiError(Exception):
    def __init__(self, category: str):
        super().__init__(MESSAGES[category])
        self.category = category
        self.message = MESSAGES[category]


def settings() -> tuple[str, str]:
    """Read .env again on each call, so editing it does not need a restart."""
    load_dotenv(ENV_FILE, override=True, encoding="utf-8-sig")  # utf-8-sig: Notepad may add a hidden mark
    key = (os.getenv("GEMINI_API_KEY") or "").strip()
    model = (os.getenv("GEMINI_MODEL") or "").strip() or DEFAULT_MODEL
    return key, model


def make_client(key: str) -> genai.Client:
    if not key or key == "...":
        raise GeminiError("missing_api_key")
    # vertexai=False: always use the AI Studio API, even if a Google Cloud variable is set on this PC.
    return genai.Client(api_key=key, vertexai=False, http_options=types.HttpOptions(timeout=60_000))


def classify(error: BaseException) -> str:
    """Turn any exception into one of the categories above. Never returns the raw error text."""
    if isinstance(error, GeminiError):
        return error.category
    if isinstance(error, errors.APIError):
        text = f"{error.status} {error.message} {error.details}".lower()
        if error.code == 401 or "api key not valid" in text or "api_key_invalid" in text:
            return "invalid_api_key"
        return {403: "permission_denied", 404: "model_unavailable", 429: "quota_exceeded",
                504: "network_timeout"}.get(error.code, "unexpected_error")
    # Network problems are wrapped in layers, so look at the whole chain.
    seen, names, text = set(), [], ""
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        names.append(type(error).__name__)
        text += f" {error}".lower()
        error = error.__cause__ or error.__context__
    if "gaierror" in names or "getaddrinfo" in text or "name resolution" in text:
        return "network_dns"
    if any("Proxy" in n for n in names):
        return "network_proxy"
    if any("Timeout" in n for n in names):
        return "network_timeout"
    if any("Connect" in n or "Network" in n for n in names):
        return "network_error"
    return "unexpected_error"
