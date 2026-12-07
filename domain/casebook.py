"""DTOs for the incident casebook workflow."""
from __future__ import annotations
from datetime import datetime
from typing import Literal
from pydantic import BaseModel, Field, field_validator

IncidentStatus = Literal["open", "in_progress", "closed"]
IncidentSeverity = Literal["low", "medium", "high", "critical"]

class IncidentCreate(BaseModel):
    title: str = Field(min_length=3, max_length=180)
    description: str | None = Field(default=None, max_length=5000)
    severity: IncidentSeverity = "medium"
    analyst: str | None = Field(default=None, max_length=128)
    alert_seqs: list[int] = Field(default_factory=list, max_length=100)
    @field_validator("title")
    @classmethod
    def clean_title(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("title_must_contain_at_least_3_characters")
        return cleaned

class IncidentUpdate(BaseModel):
    title: str | None = Field(default=None, min_length=3, max_length=180)
    description: str | None = Field(default=None, max_length=5000)
    status: IncidentStatus | None = None
    severity: IncidentSeverity | None = None
    analyst: str | None = Field(default=None, max_length=128)

class IncidentComment(BaseModel):
    body: str = Field(min_length=1, max_length=4000)
    analyst: str | None = Field(default=None, max_length=128)

    @field_validator("body")
    @classmethod
    def clean_body(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("comment_must_not_be_blank")
        return cleaned

class IncidentAlertAdd(BaseModel):
    seq: int = Field(ge=1)

class IncidentAlertOut(BaseModel):
    seq: int
    timestamp: datetime
    severity: str
    rule_id: str | None = None
    rule_description: str | None = None
    src_ip: str | None = None
    user_name: str | None = None
    message: str | None = None
    added_at: datetime

class IncidentActivityOut(BaseModel):
    id: int
    kind: str
    body: str
    analyst: str | None = None
    created_at: datetime

class IncidentOut(BaseModel):
    id: int
    title: str
    description: str | None = None
    status: IncidentStatus
    severity: IncidentSeverity
    analyst: str | None = None
    created_at: datetime
    updated_at: datetime
    closed_at: datetime | None = None
    alert_count: int = 0

class IncidentDetail(IncidentOut):
    alerts: list[IncidentAlertOut] = Field(default_factory=list)
    activity: list[IncidentActivityOut] = Field(default_factory=list)
