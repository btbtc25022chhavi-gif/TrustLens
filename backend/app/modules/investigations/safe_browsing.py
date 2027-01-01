
import httpx

from app.core.config import settings


SAFE_BROWSING_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)


def check_url_safety(url: str) -> dict:
    api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY

    if not api_key:
        return {
            "checked": False,
            "is_unsafe": False,
            "threats": [],
            "error": "API key not configured",
        }

    payload = {
        "client": {
            "clientId": "trustlens",
            "clientVersion": "1.0.0",
        },
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }

    try:
        with httpx.Client(timeout=10.0) as client:
            response = client.post(
                SAFE_BROWSING_URL,
                params={"key": api_key},
                json=payload,
            )
            response.raise_for_status()
            result = response.json()

        matches = result.get("matches", [])

        return {
            "checked": True,
            "is_unsafe": bool(matches),
            "threats": [
                {
                    "threat_type": item.get("threatType"),
                    "platform": item.get("platformType"),
                }
                for item in matches
            ],
            "error": None,
        }

    except httpx.HTTPError:
        return {
            "checked": False,
            "is_unsafe": False,
            "threats": [],
            "error": "Safe Browsing service unavailable",
        }
