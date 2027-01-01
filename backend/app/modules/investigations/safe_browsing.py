
import httpx

from app.core.config import settings


SAFE_BROWSING_URL = (
    "https://safebrowsing.googleapis.com/v4/threatMatches:find"
)


async def check_url_safety(url: str) -> dict:
    api_key = settings.GOOGLE_SAFE_BROWSING_API_KEY

    if not api_key:
        return {
            "checked": False,
            "is_unsafe": False,
            "threats": [],
            "error": "Safe Browsing API key is not configured.",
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
        async with httpx.AsyncClient(timeout=10.0) as client:
            response = await client.post(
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
                    "threat_type": match.get("threatType"),
                    "platform": match.get("platformType"),
                    "url": match.get("threat", {}).get("url"),
                }
                for match in matches
            ],
            "error": None,
        }

    except httpx.HTTPError:
        return {
            "checked": False,
            "is_unsafe": False,
            "threats": [],
            "error": "Safe Browsing service is temporarily unavailable.",
        }
