# VERITAS

An evidence-driven content threat analysis platform.

Backend: Python, FastAPI. Frontend: React, Vite, Tailwind-style CSS. Graph: NetworkX.
Existing endpoints stay the same. New modules are additive.

## Setup (Windows PowerShell, from the folder with main.py)

    python -m venv .venv
    .venv\Scripts\python.exe -m pip install -r requirements-dev.txt
    if (!(Test-Path .env)) { copy .env.example .env }
    notepad .env                      # set GEMINI_API_KEY (never commit this file)
    .venv\Scripts\python.exe test_gemini.py
    .venv\Scripts\python.exe -m pytest tests
    .venv\Scripts\python.exe -m uvicorn main:app --reload --port 8000

Second terminal:

    cd frontend
    npm ci
    npm run build
    npm run dev                       # open http://localhost:5173

## Environment variables

| Name | Example | Purpose |
|---|---|---|
| GEMINI_API_KEY | your-key-here | Online AI features. Local analysis works without it. |
| GEMINI_MODEL | gemini-3.8-flash | Model for all Gemini calls. |
| VERITAS_ALLOWED_ORIGINS | https://app.example.com | CORS origins. |
| VERITAS_SECURE_COOKIE | true | Set to true when served over HTTPS. |
| VERITAS_TRUST_PROXY | 1 | Only behind your own reverse proxy that sets X-Forwarded-For. |
| VERITAS_RATE_LIMIT | 1 | 0 turns request limits off (for tests). |

## Local analysis and online AI

Local rules always run. Gemini adds an online check: one search-backed request for text, link or image,
and for documents one search-backed request plus one document reading. 

A `quota_exceeded` result means Google refused the request (HTTP 429). Limits are per Google project, so a
second key in the same project does not help. Search grounding may not be included in the free tier for your
model: run `test_gemini.py` and check the Rate Limits page in Google AI Studio. When search is refused,
text and document checks fall back to a reading clearly labelled as not checked online, which cannot change
the score, and search is not retried for 10 minutes.

## Request limits

Login and registration: 10 per 5 minutes. AI: 30 per minute. Analysis: 60 per minute.
Limits are per client address, held in memory in one server process.

## What is new

### 1. Multi-engine detection (`detection/`)
- `detection/base.py`: `Detector` base class and `DetectionContext`.
- `detection/registry.py`: automatic discovery. Add one file under `detection/engines/`
  with a `Detector` subclass and `@register`. No application file needs to change.
- `detection/pipeline.py`: runs every applicable engine, isolates failures, records
  `detector_checks` with status (`ran`, `unavailable`, `error`, `skipped`, `not_applicable`).
- Built-in engines (`detection/engines/`):
  - `structural.py`: links, link text vs destination, attachment types.
  - `semantic.py`: context-aware semantic analysis.
  - `identity.py`: sender identity and brand/domain consistency.
  - `config_rules.py`: rules from the knowledge base file.
  - `reputation.py`: RDAP domain-age check (opt-in with `VERITAS_ENABLE_NETWORK=1`).
  - `provenance.py`: metadata, SPF/DKIM/DMARC headers, C2PA markers.
  - `llm_semantic.py`: optional LLM reading with strict Pydantic validation. The LLM
    never sets the verdict or score. Enable with `DetectionContext(use_llm=True)`.
- Every finding now carries: `detector`, `detector_version`, `finding_type`, `severity`,
  `evidence`, `explanation`, `confidence`, `entities`, `limitations`.

### 2. Context-aware semantic analysis (`detection/engines/semantic.py`)
Urgency alone is not a finding. A finding needs a risky combination in nearby
sentences (for example urgency + threat, or a credential request with negation
handling), a claim that contradicts another part of the text, or a reward combined
with a fee. Every finding includes the surrounding sentence as evidence and states
its limits.

### 3. Cross-document contradiction detection (`intelligence_engine/contradictions.py`)
`POST /api/v1/compare` with `{"items": [{"id", "content_type", "text"}, ...]}`.
Extracts and normalises organisations, sender identities, dates, contacts, amounts,
domains, instructions and affiliations. Uses fuzzy matching and token similarity.
Returns conflicting claims with source locations and explanations. Ordinary
differences are low severity and marked `requires_context`. Lookalike domains,
same sender name with a different address, and opposite fee instructions are
marked suspicious with supporting evidence.

### 4. Campaign correlation (`intelligence_engine/graph_builder.py`)
Every edge has `relationship`, `basis` (`confirmed_shared_entity` or
`inferred_similarity`), `explanation`, `confidence` and `weight`.
Relationships include shared domain, shared sender, repeated indicator,
similar sender identity, similar deceptive content and organisation impersonation.
Public mail/forms domains do not link unrelated items.

### 5. Explainable risk scoring (`Risk/explainable.py`)
Beside the 0-100 score, every response has `assessment`:
- `verdict`: `low_observed_risk`, `suspicious`, `high_risk`, `inconclusive`, `insufficient_evidence`
- `threat_severity`: combined severity of findings (noisy-OR, not a plain sum)
- `evidence_strength`: none / weak / moderate / strong
- `coverage`: share of applicable checks that completed
- `assessment_confidence`: heuristic only, `calibrated` is always `false`
- `contributions`: per-finding contribution and rationale

Failed or unavailable relevant checks lower coverage and can make the result
`inconclusive` or `insufficient_evidence`.

### 6. Authenticity and provenance (`detection/engines/provenance.py`, `Images/`, `Emails/`)
Metadata, sender authentication results, C2PA presence (not verified), identity and
domain consistency. Missing provenance is recorded as missing evidence, never as
manipulation. It is not added as a finding.

### 7. Extensible knowledge base (`knowledge/`)
Rules live in `knowledge/rules.json` (or the file in `VERITAS_RULES_FILE`). Each rule
has id, version, category, severity, evidence text, weight, confidence, expiry date,
trusted-source exceptions, enabled flag and applicable content types. Add or edit a
rule without changing Python code. Expired and disabled rules do not run. This keeps
the scanner from being limited to a few hardcoded examples: rules contribute evidence
inside the pipeline, beside independent semantic, structural, identity, reputation and
provenance engines.

### 8. Investigation and analyst feedback (`intelligence_engine/investigation.py`)
Endpoints: `POST/GET /api/v1/incidents`, `GET/PATCH /api/v1/incidents/{id}`,
`POST /api/v1/incidents/{id}/notes`, `/feedback`, `/escalate`.
Stores grouped analyses, notes, status (`open`, `in_review`, `confirmed`,
`false_positive`, `inconclusive`, `escalated`), per-finding outcomes and simulated
escalation. Feedback is never applied to scoring or models automatically
(`feedback_applied_to_models: false`).

### 9. Evaluation and tests (`tests/`)
- `test_detection_pipeline.py`: architecture, contextual analysis, knowledge base,
  LLM output validation, explainable verdicts, failed checks, missing metadata, auth failures.
- `test_contradictions.py`: extraction and conflict detection.
- `test_correlation.py`: confirmed vs inferred edges, explanation on every edge.
- `test_investigation.py`: incident workflow and feedback isolation.
- `test_evaluation.py`: synthetic labelled set (legit, suspicious, ambiguous,
  unseen wording) and measured detection coverage / false-positive rate.
Run: `.venv\Scripts\python.exe -m pytest tests`

### Bug fixes

- The old "search grounding is not in your plan" wording is removed. Error messages are
  short and user-facing.
- When the AI online check fails, the report says clearly that the AI check did not run
  and that the results come from local checks only. No administrative "online check
  unavailable" style answer is shown.
- Document checks now include a user-facing AI reading (`verification/document_review.py`)
  with validated structured output. It reads the document with its own understanding
  (for example invoice arithmetic, missing seller details, payment to a personal account,
  inconsistent dates) and talks directly to the user. It never sets the final verdict.
- Summaries are written directly to the user ("We found..."), not as an internal report.





## Limits
- Local rules and semantic patterns can miss unusual wording. A low result does not prove safety.
- Assessment confidence is a heuristic, not calibrated statistics.
- Images: metadata only. No AI-image or deepfake detector. C2PA marker is not verified.
- Network reputation (RDAP) is off by default.
- Online check: text, email and documents, first 5,000 characters.
- Gemini-powered document review and online checks require a valid `GEMINI_API_KEY` in the backend `.env` file and network access. Without it, local findings still appear and the UI labels the AI response as unavailable rather than inventing one.
- The document inspection workspace uses the extracted text returned by the authenticated document-review endpoint; it only highlights exact evidence excerpts that are present in that text.

## Same-origin frontend and API

The frontend uses relative `/api/...` URLs so the browser sends the VERITAS
HTTP-only session cookie to the same hostname that serves the UI. During local
development, Vite proxies `/api` and `/health` to `http://127.0.0.1:8000`.
Set `VERITAS_API_TARGET` only if the local FastAPI server runs elsewhere.

For deployment, serve the built `frontend/dist` directory and reverse-proxy
`/api/` (and optionally `/health`) to the FastAPI service **on the same public
origin**. Do not set `VITE_API_URL` to a different host. For example, an Nginx
server block can use:

```nginx
location /api/ {
    proxy_pass http://127.0.0.1:8000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    proxy_set_header X-Forwarded-Proto $scheme;
}
location /health {
    proxy_pass http://127.0.0.1:8000/health;
}
location / {
    root /srv/veritas/frontend/dist;
    try_files $uri $uri/ /index.html;
}
```

The public browser URL remains one hostname; the upstream proxy hop is server-to-server.


## Authentication and incident privacy



## Known limitations

- Live Gemini replies were not tested for this release.
- History is stored in the browser only.
- Password recovery, profile editing, search and notifications are not implemented.
- A document can be scored differently by the document and text checks; the higher online-stage score is shown,
  while the written summary quotes the document score.

