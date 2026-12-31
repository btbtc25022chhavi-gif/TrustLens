
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.investigation import Investigation
from app.models.evidence import Evidence
from app.models.risk_assessment import RiskAssessment
from app.models.user import User


RISK_SIGNALS = [
    (
        ["urgent", "immediately", "act now"],
        "Urgency or pressure language detected.",
        "medium",
        15,
    ),
    (
        ["otp", "password", "pin", "cvv"],
        "Sensitive authentication or payment information requested.",
        "high",
        25,
    ),
    (
        ["guaranteed job", "no interview", "instant selection"],
        "Unusually strong employment promise detected.",
        "medium",
        15,
    ),
    (
        ["processing fee", "registration fee", "pay now"],
        "Advance payment request detected.",
        "high",
        25,
    ),
    (
        ["bank details", "account number", "upi"],
        "Financial information or payment terminology detected.",
        "medium",
        15,
    ),
    (
        ["winner", "prize", "claim reward"],
        "Unexpected reward or prize language detected.",
        "medium",
        15,
    ),
    (
        ["click here", "verify your account", "login now"],
        "Potentially deceptive action or account-verification language detected.",
        "medium",
        15,
    ),
]


def analyze_input(input_value: str):
    normalized = input_value.lower()

    evidence_items = []
    score = 0

    for keywords, description, severity, points in RISK_SIGNALS:
        if any(keyword in normalized for keyword in keywords):
            evidence_items.append({
                "signal_type": "suspicious_language",
                "description": description,
                "severity": severity,
                "source": "rules_engine",
            })
            score += points

    score = min(score, 100)

    if score >= 60:
        verdict = "malicious"
    elif score >= 30:
        verdict = "suspicious"
    elif score >= 15:
        verdict = "uncertain"
    else:
        verdict = "uncertain"

    explanation = (
        f"The initial rules engine detected {len(evidence_items)} "
        f"potential risk signals. The calculated score is {score}/100. "
        "This preliminary result is not a verified security verdict."
    )

    return {
        "risk_score": float(score),
        "confidence": 0.50 if evidence_items else 0.20,
        "verdict": verdict,
        "explanation": explanation,
        "evidence": evidence_items,
    }


def create_investigation(
    db: Session,
    user: User,
    input_type: str,
    input_value: str,
):
    investigation = Investigation(
        user_id=user.id,
        input_type=input_type,
        input_value=input_value.strip(),
        status="processing",
    )

    db.add(investigation)
    db.flush()

    result = analyze_input(input_value)

    for item in result["evidence"]:
        db.add(
            Evidence(
                investigation_id=investigation.id,
                **item,
            )
        )

    db.add(
        RiskAssessment(
            investigation_id=investigation.id,
            risk_score=result["risk_score"],
            confidence=result["confidence"],
            verdict=result["verdict"],
            explanation=result["explanation"],
            model_version="rules-v1",
        )
    )

    investigation.status = "completed"

    db.commit()

    return get_investigation(
        db,
        investigation.id,
        user.id,
    )


def get_investigation(
    db: Session,
    investigation_id,
    user_id,
):
    statement = (
        select(Investigation)
        .where(
            Investigation.id == investigation_id,
            Investigation.user_id == user_id,
        )
        .options(
            selectinload(Investigation.evidence),
            selectinload(Investigation.risk_assessments),
        )
    )

    return db.scalar(statement)


def get_investigation_history(
    db: Session,
    user_id,
    skip: int = 0,
    limit: int = 20,
):
    statement = (
        select(Investigation)
        .where(Investigation.user_id == user_id)
        .options(
            selectinload(Investigation.evidence),
            selectinload(Investigation.risk_assessments),
        )
        .order_by(Investigation.created_at.desc())
        .offset(skip)
        .limit(limit)
    )

    return list(db.scalars(statement).unique().all())
