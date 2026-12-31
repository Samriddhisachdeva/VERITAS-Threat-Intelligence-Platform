"""Small in-memory request limits per client address. Counts reset when the server restarts and are
not shared between several server processes."""
import os
import time
from collections import defaultdict, deque
from threading import Lock

from fastapi import Request
from fastapi.responses import JSONResponse

# (name, path prefixes, requests allowed, window in seconds)
RULES = [
    ("auth", ("/api/v1/auth/login", "/api/v1/auth/register"), 10, 300),
    ("ai", ("/api/v1/verify"), 30, 60),
    ("analysis", ("/api/v1/analyse", "/api/v1/investigate", "/api/v1/compare"), 60, 60),
]
_hits: dict = defaultdict(deque)
_lock = Lock()


def reset():
    with _lock:
        _hits.clear()


def client_of(request: Request) -> str:
    # Trust the forwarded address only behind your own reverse proxy, otherwise anyone can fake it.
    if os.getenv("VERITAS_TRUST_PROXY") == "1":
        forwarded = request.headers.get("x-forwarded-for", "").split(",")[-1].strip()
        if forwarded:
            return forwarded
    return request.client.host if request.client else "unknown"


async def limit(request: Request, call_next):
    if request.method == "POST" and os.getenv("VERITAS_RATE_LIMIT", "1") != "0":
        for name, prefixes, allowed, window in RULES:
            if not request.url.path.startswith(prefixes):
                continue
            now = time.monotonic()
            with _lock:
                queue = _hits[(name, client_of(request))]
                while queue and queue[0] <= now - window:
                    queue.popleft()
                if len(queue) >= allowed:
                    wait = int(queue[0] + window - now) + 1
                    return JSONResponse(status_code=429, headers={"Retry-After": str(wait)}, content={"detail": {
                        "error": "rate_limited",
                        "message": f"Too many requests. Please wait {wait} seconds and try again."}})
                queue.append(now)
            break
    return await call_next(request)
