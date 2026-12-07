"""IOC enrichment endpoints."""
from __future__ import annotations

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field

from routers.dependencies import ContainerDep
from services.ioc import IOCEnrichmentResult

router = APIRouter(prefix="/api/v1/ioc", tags=["ioc-enrichment"])


class IOCEnrichmentRequest(BaseModel):
    ip: str = Field(min_length=1, max_length=64)


@router.post("/enrich", response_model=IOCEnrichmentResult, summary="Enrich an IP IOC")
async def enrich_ioc(body: IOCEnrichmentRequest, container: ContainerDep):
    """Check a public IP against configured threat-intelligence providers."""
    try:
        return await container.ioc.enrich(body.ip)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
