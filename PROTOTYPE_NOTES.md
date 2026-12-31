# VERITAS — Figma-aligned implementation

This package contains a React/FastAPI implementation updated against the actual VERITAS Figma file:
`IslfgMCQlevHMXLIzcMpjv` (Page 1).

## Design references inspected
- `1:2` — Overview Dashboard
- `13:34` — Results Screen
- `2005:18` — Document Inspection and inspection workspace components
- `2005:101` — Profile & Settings
- `2005:229` — Login & Sign-up
- `2005:2` — reusable component library

The frontend now uses the Figma palette, dark workspace/sidebar, typography direction, navigation, dashboard composition, auth split-panel composition, and account/settings layout. The existing FastAPI analysis APIs and report components remain in place.

## Run locally
Backend (from this directory):
```bash
python -m venv .venv
# activate the environment
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Frontend (second terminal):
```bash
cd frontend
npm ci
npm run dev
```

Use the same hostname for frontend and API (both `localhost` or both `127.0.0.1`) so session cookies are consistent.

## Verification performed in this environment
- Python syntax compilation: 59 Python files passed.
- Authentication flow test: `pytest -q tests/test_auth_prototype.py` — 1 passed.
- Full pytest collection was blocked because `google.genai` is not installed in this execution environment.
- Frontend dependency installation/build could not be completed here; npm dependency installation did not finish. A successful Vite build and browser/E2E test have therefore NOT been established.

## Important: not a production release yet
This is a Figma-aligned implementation package, not a verified production release and not a live bidirectional Figma/code sync. Figma and the React application remain separate artifacts; design changes in Figma do not automatically update this codebase.

Before public deployment, the following remain required:
- install dependencies and run the full backend suite and frontend production build;
- add automated browser/E2E coverage for registration, login, logout, all analysis types, report rendering, history and responsive layouts;
- move authentication to a production identity/session design with rate limiting, email verification/recovery, CSRF protection and secure deployment cookie settings;
- enforce authorization on protected backend endpoints (the current analysis endpoints are still public);
- persist user-owned history server-side if cross-device history is required;
- configure secrets, HTTPS, exact CORS origins, database backups and operational monitoring;
- complete visual screenshot comparison against each target Figma frame, including all nested states and supplied assets.

Do not use this package as a public production service until these checks and security changes are completed.
