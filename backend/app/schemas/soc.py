"""Request bodies for analyst actions."""
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import ALERT_STATUSES, INCIDENT_STATUSES, SEVERITIES

Severity = Literal[SEVERITIES]
AlertStatus = Literal[ALERT_STATUSES]
IncidentStatus = Literal[INCIDENT_STATUSES]
RecordId = Annotated[int, Field(ge=1, le=2_147_483_647)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class AlertUpdate(Strict):
    status: AlertStatus


class Note(Strict):
    body: str = Field(min_length=1, max_length=4000)


class IncidentCreate(Strict):
    title: str = Field(min_length=1, max_length=200)
    description: str = Field(default="", max_length=4000)
    severity: Severity
    alert_ids: list[RecordId] = Field(min_length=1, max_length=100)


class IncidentUpdate(Strict):
    status: IncidentStatus | None = None
    severity: Severity | None = None
    resolution: str | None = Field(default=None, min_length=1, max_length=4000)


class AlertLinks(Strict):
    alert_ids: list[RecordId] = Field(min_length=1, max_length=100)


class Evidence(Strict):
    reference: str = Field(min_length=1, max_length=500)


class RuleUpdate(Strict):
    enabled: bool | None = None
    threshold: int | None = Field(default=None, ge=1, le=100_000)
