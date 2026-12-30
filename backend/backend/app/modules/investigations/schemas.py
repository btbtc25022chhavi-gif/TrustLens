
from typing import Literal
from pydantic import BaseModel, Field, field_validator


class InvestigationRequest(BaseModel):

    content: str = Field(
        min_length=3,
        max_length=10000
    )

    content_type: Literal[
        "url",
        "text",
        "job_offer",
        "payment_message"
    ]

    @field_validator("content")
    @classmethod
    def validate_content(cls, value):
        value = value.strip()

        if not value:
            raise ValueError("Content cannot be empty")

        return value


class InvestigationResponse(BaseModel):

    status: str
    risk_score: int
    risk_level: str
    confidence: float
    evidence: list[str]
