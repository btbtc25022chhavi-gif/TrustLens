
import ipaddress
import re
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.investigation import Investigation
from app.models.evidence import Evidence
from app.models.risk_assessment import RiskAssessment
from app.models.user import User


MODEL_VERSION = "rules-v2"

RISK_SIGNALS = [
    (
        ["urgent", "immediately", "act now", "limited time",
         "within 24 hours", "account suspended"],
        "urgency",
        "Urgency or pressure language detected.",
        "medium",
        15,
    ),
    (
        ["otp", "password", "pin", "cvv", "verification code",
         "one time password", "security code"],
        "credential_theft",
        "Sensitive authentication or payment credentials requested.",
        "high",
        30,
    ),
    (
        ["guaranteed job", "no interview", "instant selection",
         "100% placement", "job confirmed", "work from home guaranteed"],
        "employment_fraud",
        "Unusually strong or unverifiable employment promise detected.",
        "high",
        25,
    ),
    (
        ["processing fee", "registration fee", "pay now",
         "security deposit", "refundable fee", "joining fee",
         "training fee"],
        "advance_payment",
        "Advance payment or employment-related fee request detected.",
        "high",
        30,
    ),
    (
        ["bank details", "account number", "upi id",
         "send money", "transfer money", "beneficiary details"],
        "financial_request",
        "Financial information or payment request detected.",
        "medium",
        15,
    ),
    (
        ["winner", "prize", "claim reward", "lottery",
         "you have won", "free gift"],
        "reward_fraud",
        "Unexpected reward or prize-related language detected.",
        "medium",
        15,
    ),
    (
        ["click here", "verify your account", "login now",
         "update your account", "confirm your identity"],
        "deceptive_action",
        "Potentially deceptive account verification or action request detected.",
        "medium",
        15,
    ),
    (
        ["telegram payment", "whatsapp payment",
         "pay through personal upi", "send payment screenshot"],
        "suspicious_payment",
        "Potentially suspicious payment instructions detected.",
        "high",
        25,
    ),
]


SHORTENER_DOMAINS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at",
    "rb.gy",
}


def _add_evidence(
    evidence_items,
    signal_type,
    description,
    severity,
):
    evidence_items.append({
        "signal_type": signal_type,
        "description": description,
        "severity": severity,
        "source": "rules_engine",
    })


def _analyze_text(text, evidence_items):
    normalized = re.sub(r"\s+", " ", text.lower())

    for keywords, signal_type, description, severity, points in RISK_SIGNALS:
        matched = [
            keyword for keyword in keywords
            if re.search(
                r"(?<!\w)" + re.escape(keyword) + r"(?!\w)",
                normalized,
            )
        ]

        if matched:
            _add_evidence(
                evidence_items,
                signal_type,
                description,
                severity,
            )

    return normalized


def _extract_urls(text):
    pattern = r"https?://[^\s<>'\"`]+"

    urls = re.findall(pattern, text, flags=re.IGNORECASE)

    return [
        url.rstrip(".,!?;:)]}")
        for url in urls
    ]


def _analyze_url(url, evidence_items):
    try:
        parsed = urlparse(url.strip())

        if parsed.scheme not in {"http", "https"}:
            return

        hostname = parsed.hostname

        if not hostname:
            return

        hostname = hostname.lower()

        if parsed.username or parsed.password:
            _add_evidence(
                evidence_items,
                "url_userinfo",
                "URL contains embedded user credentials, which can be used to disguise the actual destination.",
                "high",
            )

        try:
            ipaddress.ip_address(hostname)
            is_ip = True
        except ValueError:
            is_ip = False

        if is_ip:
            _add_evidence(
                evidence_items,
                "ip_address_host",
                "URL uses a direct IP address instead of a conventional domain name.",
                "medium",
            )

        if hostname in SHORTENER_DOMAINS:
            _add_evidence(
                evidence_items,
                "shortened_url",
                "URL uses a link-shortening service that hides the final destination.",
                "medium",
            )

        if "xn--" in hostname:
            _add_evidence(
                evidence_items,
                "punycode_domain",
                "Domain contains Punycode encoding and requires additional scrutiny.",
                "medium",
            )

        if len(hostname) > 75:
            _add_evidence(
                evidence_items,
                "long_domain",
                "Unusually long hostname detected.",
                "medium",
            )

        if hostname.count(".") >= 4:
            _add_evidence(
                evidence_items,
                "nested_subdomains",
                "URL contains an unusually large number of subdomains.",
                "low",
            )

        if parsed.scheme == "http":
            _add_evidence(
                evidence_items,
                "insecure_http",
                "URL does not use HTTPS encryption.",
                "low",
            )

    except (ValueError, TypeError):
        return


def analyze_input(input_value: str, input_type: str = "text"):
    if not isinstance(input_value, str) or not input_value.strip():
        raise ValueError("Investigation input cannot be empty.")

    text = input_value.strip()

    evidence_items = []

    normalized = _analyze_text(text, evidence_items)

    urls = _extract_urls(text)

    for url in urls:
        _analyze_url(url, evidence_items)

    if input_type.lower() == "url" and not urls:
        _analyze_url(text, evidence_items)

    weights = {
        "low": 5,
        "medium": 15,
        "high": 25,
        "critical": 35,
    }

    score = min(
        100,
        sum(weights[item["severity"]] for item in evidence_items),
    )

    if score >= 60:
        verdict = "malicious"
    elif score >= 30:
        verdict = "suspicious"
    else:
        verdict = "uncertain"

    if score == 0:
        confidence = 0.20
    else:
        confidence = min(
            0.90,
            0.40 + (len(evidence_items) * 0.10),
        )

    explanation = (
        f"TrustLens Detection Engine {MODEL_VERSION} identified "
        f"{len(evidence_items)} potential risk indicators. "
        f"Calculated risk score: {score}/100. "
        f"Preliminary classification: {verdict}. "
        "This is a rule-based assessment, not a verified security verdict."
    )

    return {
        "risk_score": float(score),
        "confidence": round(confidence, 2),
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

    try:
        db.add(investigation)
        db.flush()

        result = analyze_input(
            input_value,
            input_type,
        )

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
                model_version=MODEL_VERSION,
            )
        )

        investigation.status = "completed"

        db.commit()

    except Exception:
        db.rollback()
        raise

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
        .where(
            Investigation.user_id == user_id
        )
        .options(
            selectinload(Investigation.evidence),
            selectinload(Investigation.risk_assessments),
        )
        .order_by(
            Investigation.created_at.desc()
        )
        .offset(max(0, skip))
        .limit(min(max(1, limit), 100))
    )

    return list(
        db.scalars(statement).unique().all()
    )
