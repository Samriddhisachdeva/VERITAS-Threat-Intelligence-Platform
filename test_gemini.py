"""Real Gemini connection test. Run from the project root:  python test_gemini.py
Sends real requests. Never prints your API key."""
import os
import socket

from google.genai import types

from verification.gemini_client import ENV_FILE, GeminiError, classify, make_client, settings

HOST = "generativelanguage.googleapis.com"


def report(name, error):
    category = classify(error)
    code = getattr(error, "code", "")
    print(f"{name}: FAILED [{category}] {code} {GeminiError(category).message}")


def main() -> int:
    key, model = settings()
    print(f".env found: {ENV_FILE.is_file()}")
    print(f"API key present: {bool(key)}")
    print(f"Model: {model}")
    print("Proxy variables set:", [n for n in os.environ if n.lower().endswith("_proxy")] or "none")

    try:
        socket.getaddrinfo(HOST, 443)
        print(f"1. DNS lookup of {HOST}: OK")
    except OSError:
        print(f"1. DNS lookup of {HOST}: FAILED (a network problem, not a key problem)")
        print("   If you use a proxy this step can fail while the requests below still work.")

    try:
        client = make_client(key)
        reply = client.models.generate_content(model=model, contents="Reply with exactly: GEMINI_OK")
        print(f"2. Plain request: OK -> {reply.text!r}")
    except Exception as error:
        report("2. Plain request", error)
        return 1

    try:
        reply = client.models.generate_content(
            model=model,
            contents="Use Google Search: what is the official website of AICTE?",
            config=types.GenerateContentConfig(tools=[types.Tool(google_search=types.GoogleSearch())]),
        )
        meta = reply.candidates[0].grounding_metadata
        count = len((meta and meta.grounding_chunks) or [])
        print(f"3. Google Search grounding: {'OK' if count else 'NO SOURCES RETURNED'} ({count} sources)")
        print(f"   {reply.text}")
        return 0 if count else 1
    except Exception as error:
        report("3. Google Search grounding", error)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
