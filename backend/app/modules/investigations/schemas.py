
from datetime import datetime
from uuid import UUID
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field


InputType = Literal[
    "url",
    "message",
    "job_offer",
    "payment_message"
]


class InvestigationCreate(BaseModel):
    input_type: InputType
    input_value: str = Field(min_length=3, max_length=10000)


class EvidenceResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    signal_type: str
    description: str
    severity: str
    source: str
    created_at: datetime


class RiskAssessmentResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    risk_score: float
    confidence: float
    verdict: str
    explanation: str | None
    model_version: str | None
    created_at: datetime


class InvestigationResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    input_type: str
    input_value: str
    status: str
    created_at: datetime
    updated_at: datetime
    evidence: list[EvidenceResponse]
    risk_assessments: list[RiskAssessmentResponse]
