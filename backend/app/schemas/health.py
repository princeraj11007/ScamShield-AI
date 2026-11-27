"""Pydantic response schema for the health-check endpoint."""

from pydantic import BaseModel, Field


class HealthResponse(BaseModel):
    """Health status payload returned by GET /api/health."""

    status: str
    service: str
    version: str
    environment: str
    timestamp: str
    gemini_configured: bool = False
    gemini_status: str = "unavailable"
    ml_status: dict[str, dict[str, object]] = Field(default_factory=dict)
