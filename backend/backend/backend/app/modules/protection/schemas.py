
from pydantic import BaseModel, Field


class BlockDomainRequest(BaseModel):

    domain: str = Field(
        min_length=3,
        max_length=253
    )

    reason: str = Field(
        min_length=3,
        max_length=500
    )

    risk_score: int = Field(
        ge=0,
        le=100
    )


class BlockDomainResponse(BaseModel):

    id: int
    domain: str
    reason: str
    risk_score: int
    is_active: bool


class BlockedDomainListResponse(BaseModel):

    total: int
    blocked_domains: list[BlockDomainResponse]
