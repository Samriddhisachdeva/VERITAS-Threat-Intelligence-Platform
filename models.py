"""Request shape for POST /api/v1/investigate."""
from typing import Optional

from pydantic import BaseModel, Field


class InvestigateRequest(BaseModel):
    content_type: Optional[str] = None
    analysis_result: Optional[dict] = None              # one Part 1 result (as in the contract)
    analysis_results: list[dict] = Field(default_factory=list)  # several, needed for correlation
    urls: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)
