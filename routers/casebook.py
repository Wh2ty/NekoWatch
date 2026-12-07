"""Incident Casebook API: investigations, linked alerts and analyst timeline."""
from __future__ import annotations
from fastapi import APIRouter, HTTPException, status
from domain.casebook import (IncidentAlertAdd, IncidentComment, IncidentCreate,
    IncidentDetail, IncidentOut, IncidentUpdate)
from routers.dependencies import ContainerDep

router = APIRouter(prefix="/api/v1/incidents", tags=["incident-casebook"])

@router.get("", response_model=list[IncidentOut], summary="List investigations")
async def list_incidents(container: ContainerDep):
    return await container.casebook.list()

@router.post("", response_model=IncidentOut, status_code=status.HTTP_201_CREATED, summary="Create investigation")
async def create_incident(body: IncidentCreate, container: ContainerDep):
    try:
        return await container.casebook.create(body)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc

@router.get("/{incident_id}", response_model=IncidentDetail, summary="Get investigation")
async def get_incident(incident_id: int, container: ContainerDep):
    result = await container.casebook.detail(incident_id)
    if result is None: raise HTTPException(404, "incident_not_found")
    return result

@router.patch("/{incident_id}", response_model=IncidentOut, summary="Update investigation")
async def update_incident(incident_id: int, body: IncidentUpdate, container: ContainerDep):
    result = await container.casebook.update(incident_id, body)
    if result is None: raise HTTPException(404, "incident_not_found")
    return result

@router.post("/{incident_id}/alerts", status_code=204, summary="Attach alert to investigation")
async def add_alert(incident_id: int, body: IncidentAlertAdd, container: ContainerDep):
    try:
        if not await container.casebook.add_alert(incident_id, body.seq):
            raise HTTPException(404, "incident_not_found")
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc

@router.delete("/{incident_id}/alerts/{seq}", status_code=204, summary="Detach alert")
async def remove_alert(incident_id: int, seq: int, container: ContainerDep):
    if not await container.casebook.remove_alert(incident_id, seq):
        raise HTTPException(404, "incident_alert_not_found")

@router.post("/{incident_id}/comments", status_code=201, summary="Add analyst comment")
async def add_comment(incident_id: int, body: IncidentComment, container: ContainerDep):
    if not await container.casebook.comment(incident_id, body.body, body.analyst):
        raise HTTPException(404, "incident_not_found")
    return {"ok": True}
