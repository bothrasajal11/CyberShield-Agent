
"""
CyberShield Agent
Module: URL Feature Extraction and Baseline Risk Analysis

This module analyzes URL structure only.
It does not open or visit the website.

The extracted features will later be used by our
Machine Learning phishing detection model.
"""

import re
from urllib.parse import urlparse


SUSPICIOUS_KEYWORDS = [
    "login",
    "verify",
    "account",
    "update",
    "secure",
    "banking",
    "password",
    "signin",
    "confirm",
    "wallet",
    "credential",
    "authentication",
]

SHORTENING_SERVICES = [
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "shorturl.at",
    "is.gd",
    "ow.ly",
    "buff.ly",
]


def extract_url_features(url: str) -> dict:
    """
    Extract numerical features from any supplied URL.

    These features can be used by a Machine Learning model.
    """

    url = url.strip()

    # Add a scheme only for parsing if one is missing.
    parse_url = url if "://" in url else "https://" + url

    parsed = urlparse(parse_url)

    hostname = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""
    full_url = url.lower()

    features = {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "at_symbol_count": url.count("@"),
        "digit_count": sum(char.isdigit() for char in url),
        "https_present": int(parsed.scheme.lower() == "https"),
        "ip_address_in_url": int(
            bool(
                re.fullmatch(
                    r"\d{1,3}(\.\d{1,3}){3}",
                    hostname
                )
            )
        ),
        "suspicious_keyword_count": sum(
            keyword in full_url
            for keyword in SUSPICIOUS_KEYWORDS
        ),
        "url_shortener": int(
            any(
                hostname.lower() == service
                or hostname.lower().endswith("." + service)
                for service in SHORTENING_SERVICES
            )
        ),
    }

    return features


def analyze_url(url: str) -> dict:
    """
    Analyze URL structure and generate a baseline risk score.

    This is a preliminary rule-based assessment.
    It is not a definitive phishing verdict.
    """

    if not isinstance(url, str) or not url.strip():
        return {
            "url": url,
            "status": "invalid",
            "risk_score": 0,
            "risk_level": "Unknown",
            "is_suspicious": False,
            "reasons": ["URL is empty or invalid."],
            "features": {},
        }

    features = extract_url_features(url)

    reasons = []
    score = 0

    if features["url_length"] > 75:
        score += 15
        reasons.append("The URL is unusually long.")

    if features["at_symbol_count"] > 0:
        score += 25
        reasons.append("The URL contains an @ symbol.")

    if features["ip_address_in_url"]:
        score += 25
        reasons.append("The hostname appears to use an IP address.")

    if features["suspicious_keyword_count"] > 0:
        score += 10
        reasons.append(
            "The URL contains security-sensitive keywords."
        )

    if features["url_shortener"]:
        score += 15
        reasons.append(
            "The URL uses a known URL-shortening service."
        )

    if not features["https_present"]:
        score += 10
        reasons.append("The URL does not use HTTPS.")

    score = min(score, 100)

    if score >= 60:
        risk_level = "High"
    elif score >= 30:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    if not reasons:
        reasons.append(
            "No suspicious URL indicators were found by these basic rules."
        )

    return {
        "url": url,
        "status": "analyzed",
        "risk_score": score,
        "risk_level": risk_level,
        "is_suspicious": score >= 30,
        "reasons": reasons,
        "features": features,
    }


if __name__ == "__main__":

    user_url = input("Enter a URL to analyze: ")

    result = analyze_url(user_url)

    print("\n========== CYBERSHIELD URL ANALYSIS ==========")

    print("URL:", result["url"])
    print("Status:", result["status"])
    print("Risk Level:", result["risk_level"])
    print("Risk Score:", result["risk_score"], "/ 100")
    print("Suspicious:", result["is_suspicious"])

    print("\nReasons:")
    for reason in result["reasons"]:
        print("-", reason)

    print("\nExtracted Features:")
    for feature, value in result["features"].items():
        print(f"{feature}: {value}")

    print("============================================")
