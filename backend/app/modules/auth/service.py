
import ipaddress
import re
from urllib.parse import urlparse

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.investigation import Investigation
from app.models.evidence import Evidence
from app.models.risk_assessment import RiskAssessment
from app.models.user import User

from app.modules.investigations.safe_browsing import (
    check_url_safety,
    SafeBrowsingError,
)


MODEL_VERSION = "rules-v2+google-safe-browsing-v1"

MAX_URL_LOOKUPS = 5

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


SEVERITY_WEIGHTS = {
    "low": 5,
    "medium": 15,
    "high": 25,
    "critical": 35,
}


def _add_evidence(
    evidence_items,
    signal_type,
    description,
    severity,
    source="rules_engine",
):
    evidence_items.append({
        "signal_type": signal_type,
        "description": description,
        "severity": severity,
        "source": source,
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


def _collect_urls(input_value, input_type):
    if input_type.lower() == "url":
        candidates = [input_value.strip()]
    else:
        candidates = _extract_urls(input_value)

    unique_urls = []
    seen = set()

    for url in candidates:
        normalized = url.strip().rstrip(".,!?;:)]}")

        if normalized.lower() not in seen:
            seen.add(normalized.lower())
            unique_urls.append(normalized)

        if len(unique_urls) >= MAX_URL_LOOKUPS:
            break

    return unique_urls


def _add_google_threat_evidence(
    evidence_items,
    threat,
):
    threat_type = threat.get("threat_type") or "UNKNOWN"

    matched_url = threat.get("matched_url") or "Submitted URL"

    _add_evidence(
        evidence_items,
        signal_type=(
            "google_safe_browsing_"
            + threat_type.lower()
        ),
        description=(
            f"Google Safe Browsing identified a known "
            f"{threat_type} threat associated with {matched_url}."
        ),
        severity="critical",
        source="google_safe_browsing",
    )


def _calculate_assessment(
    evidence_items,
    external_threat_detected=False,
    lookup_failed=False,
):
    score = min(
        100,
        sum(
            SEVERITY_WEIGHTS[item["severity"]]
            for item in evidence_items
        ),
    )

    # A confirmed external threat match must not be classified
    # as merely suspicious because of a low evidence count.
    if external_threat_detected:
        score = max(score, 60)

    if score >= 60:
        verdict = "malicious"
    elif score >= 30:
        verdict = "suspicious"
    elif score > 0:
        verdict = "uncertain"
    else:
        verdict = "uncertain"

    if score == 0:
        confidence = 0.20
    else:
        confidence = min(
            0.90,
            0.40 + (len(evidence_items) * 0.10),
        )

    if external_threat_detected:
        confidence = max(confidence, 0.90)

    if lookup_failed:
        confidence = max(0.10, confidence - 0.15)

    return score, round(confidence, 2), verdict


def analyze_input(input_value: str, input_type: str = "text"):
    if not isinstance(input_value, str) or not input_value.strip():
        raise ValueError("Investigation input cannot be empty.")

    text = input_value.strip()

    evidence_items = []

    _analyze_text(text, evidence_items)

    urls = _extract_urls(text)

    for url in urls:
        _analyze_url(url, evidence_items)

    if input_type.lower() == "url" and not urls:
        _analyze_url(text, evidence_items)

    score, confidence, verdict = _calculate_assessment(
        evidence_items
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
        "confidence": confidence,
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
    if not isinstance(input_value, str) or not input_value.strip():
        raise ValueError("Investigation input cannot be empty.")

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

        urls = _collect_urls(input_value, input_type)

        external_threat_detected = False
        lookup_failed = False
        successful_lookups = 0

        for url in urls:
            try:
                safe_browsing_result = check_url_safety(url)

                successful_lookups += 1

                for threat in safe_browsing_result["threats"]:
                    external_threat_detected = True

                    _add_google_threat_evidence(
                        result["evidence"],
                        threat,
                    )

            except ValueError:
                # Invalid URL: do not send it to the external API.
                continue

            except SafeBrowsingError:
                # Keep the investigation available, but do not
                # represent an unavailable lookup as a safe result.
                lookup_failed = True

        score, confidence, verdict = _calculate_assessment(
            result["evidence"],
            external_threat_detected=external_threat_detected,
            lookup_failed=lookup_failed,
        )

        result["risk_score"] = float(score)
        result["confidence"] = confidence
        result["verdict"] = verdict

        explanation = (
            f"TrustLens Detection Engine {MODEL_VERSION} identified "
            f"{len(result['evidence'])} risk indicators. "
            f"Calculated risk score: {score}/100. "
            f"Preliminary classification: {verdict}. "
        )

        if urls:
            explanation += (
                f"Google Safe Browsing lookups completed: "
                f"{successful_lookups}/{len(urls)}. "
            )

        if external_threat_detected:
            explanation += (
                "Google Safe Browsing reported at least one "
                "known threat match. "
            )

        if lookup_failed:
            explanation += (
                "One or more external threat lookups failed. "
                "The absence of a threat match must not be "
                "interpreted as proof that the URL is safe. "
            )
        elif urls and not external_threat_detected:
            explanation += (
                "No known threat match was returned for the "
                "successfully checked URLs. This does not "
                "guarantee that they are safe. "
            )

        explanation += (
            "Assessment combines rule-based indicators and "
            "available external threat intelligence."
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
                explanation=explanation,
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
