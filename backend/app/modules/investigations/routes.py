
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.db.session import get_db
from app.models.user import User
from app.modules.auth.routes import get_current_user

from app.modules.investigations.schemas import (
    InvestigationCreate,
    InvestigationResponse,
)

from app.modules.investigations.service import (
    create_investigation,
    get_investigation,
    get_investigation_history,
)


router = APIRouter(
    prefix="/investigations",
    tags=["Investigations"],
)


@router.post(
    "",
    response_model=InvestigationResponse,
    status_code=status.HTTP_201_CREATED,
)
def create(
    data: InvestigationCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    try:
        return create_investigation(
            db=db,
            user=current_user,
            input_type=data.input_type,
            input_value=data.input_value,
        )
    except Exception:
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Investigation could not be completed.",
        )


@router.get(
    "",
    response_model=list[InvestigationResponse],
)
def history(
    skip: int = Query(default=0, ge=0),
    limit: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return get_investigation_history(
        db=db,
        user_id=current_user.id,
        skip=skip,
        limit=limit,
    )


@router.get(
    "/{investigation_id}",
    response_model=InvestigationResponse,
)
def detail(
    investigation_id: UUID,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    investigation = get_investigation(
        db=db,
        investigation_id=investigation_id,
        user_id=current_user.id,
    )

    if investigation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not found.",
        )

    return investigation
