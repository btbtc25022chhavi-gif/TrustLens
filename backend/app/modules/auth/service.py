
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.security import (
    hash_password,
    verify_password,
    create_access_token
)
from app.models.user import User


def register_user(
    db: Session,
    email: str,
    password: str
) -> User:

    normalized_email = email.strip().lower()

    existing_user = db.scalar(
        select(User).where(User.email == normalized_email)
    )

    if existing_user:
        raise ValueError("Email is already registered.")

    new_user = User(
        email=normalized_email,
        password_hash=hash_password(password)
    )

    db.add(new_user)

    try:
        db.commit()
        db.refresh(new_user)
    except IntegrityError:
        db.rollback()
        raise ValueError("Email is already registered.")

    return new_user


def authenticate_user(
    db: Session,
    email: str,
    password: str
) -> User | None:

    normalized_email = email.strip().lower()

    user = db.scalar(
        select(User).where(User.email == normalized_email)
    )

    if user is None:
        return None

    if not verify_password(password, user.password_hash):
        return None

    return user


def generate_user_token(user: User) -> str:

    return create_access_token(
        data={"sub": str(user.id)}
    )
