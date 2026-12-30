import uuid
from datetime import datetime

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    String,
    Text,
    Uuid,
    func
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


class Investigation(Base):
    __tablename__ = "investigations"

    __table_args__ = (
        CheckConstraint(
            "input_type IN ('url', 'message', 'job_offer', 'payment_message')",
            name="ck_investigation_input_type"
        ),
        CheckConstraint(
            "status IN ('pending', 'processing', 'completed', 'failed')",
            name="ck_investigation_status"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        primary_key=True,
        default=uuid.uuid4
    )

    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid(as_uuid=True),
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True
    )

    input_type: Mapped[str] = mapped_column(
        String(30),
        nullable=False
    )

    input_value: Mapped[str] = mapped_column(
        Text,
        nullable=False
    )

    status: Mapped[str] = mapped_column(
        String(20),
        default="pending",
        server_default="pending",
        nullable=False
    )

    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        nullable=False
    )

    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        server_default=func.now(),
        onupdate=func.now(),
        nullable=False
    )

    user: Mapped["User"] = relationship(
        back_populates="investigations"
    )

    evidence: Mapped[list["Evidence"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
        passive_deletes=True
    )

    risk_assessments: Mapped[list["RiskAssessment"]] = relationship(
        back_populates="investigation",
        cascade="all, delete-orphan",
        passive_deletes=True
    )
