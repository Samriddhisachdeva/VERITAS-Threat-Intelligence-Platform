"""VERITAS - Content Analysis Engine API.

Run from the project root (the folder that contains main.py):

    uvicorn main:app --reload --port 8000

Endpoints
---------
GET  /health
GET  /api/v1/contract
GET  /api/v1/detectors              list registered detection engines
POST /api/v1/analyse/document       multipart file  (PDF or DOCX)
POST /api/v1/analyse/image          multipart file  (JPG, PNG, WEBP, TIFF, BMP, GIF)
POST /api/v1/analyse/email          JSON {"raw_email": "..."}  (headers optional)
POST /api/v1/analyse/text           JSON {"text": "..."}
POST /api/v1/investigate            correlate one or more analyses
POST /api/v1/compare                cross-document contradiction detection
POST /api/v1/verify                 online claim check (text)
POST /api/v1/verify/document        online check + AI document reading
POST /api/v1/verify/link            online link check
POST /api/v1/verify/image           online image check
POST /api/v1/incidents ...          analyst workflow (see investigation_router.py)

Every analysis endpoint returns the same ``AnalysisResponse`` schema
(see Risk/scoring.py). Rejected input returns HTTP 400 with
``{"detail": {"error": "<code>", "message": "<text>"}}``.
"""
from __future__ import annotations
from dotenv import load_dotenv
load_dotenv()
from intelligence_engine.investigation_router import router as investigation_router
from intelligence_engine.router import router as intelligence_router
from verification.router import router as verification_router
import os
from verification.extra import router as extra_router

from fastapi import Depends, FastAPI, File, HTTPException, Request, UploadFile
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from auth import current, router as auth_router
from ratelimit import limit
from detection.registry import detector_catalog
from Documents.document_analyser import analyse_document
from Documents.extract import ExtractionError
from Documents.upload import MAX_FILE_SIZE_BYTES as MAX_DOC_BYTES
from Documents.upload import UploadValidationError
from Emails.phishing_detector import analyse_email, analyse_text
from Images.image_analyser import analyse_image
from Images.metadata import ImageValidationError
from Images.metadata import MAX_FILE_SIZE_BYTES as MAX_IMAGE_BYTES
from Risk.scoring import AnalysisResponse

APP_VERSION = "0.2.0"

app = FastAPI(
    title="VERITAS Content Analysis Engine",
    description=(
        "Analyses one item of digital content (document, email, text or image) with multiple "
        "independent detection engines and returns evidence-backed findings, a 0-100 risk score "
        "and a separate explainable assessment (threat severity, evidence strength, coverage, "
        "assessment confidence)."
    ),
    version=APP_VERSION,
)
app.include_router(auth_router)
app.include_router(intelligence_router)
app.include_router(verification_router)
app.include_router(extra_router)
app.include_router(investigation_router)

app.middleware("http")(limit)

# CORS: comma-separated origins in VERITAS_ALLOWED_ORIGINS. Default: the local Vite frontend only.
_origins = os.getenv("VERITAS_ALLOWED_ORIGINS", "http://localhost:5173,http://127.0.0.1:5173")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"] if _origins.strip() == "*" else [o.strip() for o in _origins.split(",") if o.strip()],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


class EmailRequest(BaseModel):
    raw_email: str = Field(..., min_length=1, max_length=200_000, description="Pasted email text. Headers are optional.")


class TextRequest(BaseModel):
    text: str = Field(..., min_length=1, max_length=200_000, description="Pasted text or chat message.")


def _bad_request(code: str, message: str) -> HTTPException:
    return HTTPException(status_code=400, detail={"error": code, "message": message})


async def _read_limited(upload: UploadFile, limit: int) -> bytes:
    """Read an upload, but stop if it passes the size limit."""
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = await upload.read(1024 * 1024)
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise _bad_request("file_too_large", f"The file is larger than {limit // (1024 * 1024)} MB.")
        chunks.append(chunk)
    return b"".join(chunks)


@app.exception_handler(UploadValidationError)
async def _handle_upload_error(_: Request, exc: UploadValidationError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": {"error": exc.code, "message": exc.message}})


@app.exception_handler(ExtractionError)
async def _handle_extract_error(_: Request, exc: ExtractionError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": {"error": exc.code, "message": exc.message}})


@app.exception_handler(ImageValidationError)
async def _handle_image_error(_: Request, exc: ImageValidationError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": {"error": exc.code, "message": exc.message}})


@app.exception_handler(RequestValidationError)
async def _handle_validation_error(_: Request, exc: RequestValidationError) -> JSONResponse:
    fields = ", ".join(sorted({str(e["loc"][-1]) for e in exc.errors()}))
    return JSONResponse(status_code=422, content={"detail": {
        "error": "invalid_request", "message": f"Missing or invalid input: {fields}."}})


@app.get("/health")
async def health() -> dict:
    return {"status": "ok", "service": "veritas-content-engine", "version": APP_VERSION}


@app.get("/api/v1/contract")
async def contract() -> dict:
    """Return the JSON Schema of the response, so Part 2 and the frontend can align."""
    return AnalysisResponse.model_json_schema()


@app.get("/api/v1/detectors")
async def detectors() -> dict:
    """List detection engines. Add a new file under detection/engines/ and it appears here."""
    return {"detectors": detector_catalog()}


@app.post("/api/v1/analyse/document", response_model=AnalysisResponse)
async def analyse_document_endpoint(file: UploadFile = File(...), user=Depends(current)) -> AnalysisResponse:
    data = await _read_limited(file, MAX_DOC_BYTES)
    return analyse_document(file.filename or "document", data)


@app.post("/api/v1/analyse/image", response_model=AnalysisResponse)
async def analyse_image_endpoint(file: UploadFile = File(...), user=Depends(current)) -> AnalysisResponse:
    data = await _read_limited(file, MAX_IMAGE_BYTES)
    return analyse_image(file.filename or "image", data)


@app.post("/api/v1/analyse/email", response_model=AnalysisResponse)
async def analyse_email_endpoint(body: EmailRequest, user=Depends(current)) -> AnalysisResponse:
    if not body.raw_email.strip():
        raise _bad_request("empty_input", "The email text is empty.")
    return analyse_email(body.raw_email)


@app.post("/api/v1/analyse/text", response_model=AnalysisResponse)
async def analyse_text_endpoint(body: TextRequest, user=Depends(current)) -> AnalysisResponse:
    if not body.text.strip():
        raise _bad_request("empty_input", "The text is empty.")
    return analyse_text(body.text)


if __name__ == "__main__":
    import uvicorn

    uvicorn.run("main:app", host="127.0.0.1", port=int(os.getenv("PORT", "8000")), reload=False)
