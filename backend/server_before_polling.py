
import os
import time
import ipaddress
import re

import requests
from dotenv import load_dotenv
from flask import Flask, request, jsonify
from urllib.parse import urlparse


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

app = Flask(__name__)

VT_API_KEY = os.getenv("VT_API_KEY")
VT_URL = "https://www.virustotal.com/api/v3/urls"

PORT = 5001


# --------------------------------------------------
# HOME / HEALTH ENDPOINT
# --------------------------------------------------

@app.route("/", methods=["GET"])
def home():
    return jsonify({
        "status": "online",
        "service": "ThapCyber Backend",
        "message": "Cybersecurity API is running"
    }), 200


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "healthy",
        "virustotal_configured": bool(VT_API_KEY)
    }), 200


# --------------------------------------------------
# URL STRUCTURE ANALYSIS
# --------------------------------------------------

def analyze_url_structure(url):
    """
    Analyse URL characteristics locally.
    These are warning indicators, not proof
    that a website is malicious.
    """

    parsed = urlparse(url)

    hostname = (parsed.hostname or "").lower()

    reasons = []
    indicators = []
    score = 0

    # Protocol analysis
    if parsed.scheme.lower() == "http":
        score += 15

        indicators.append(
            "The URL uses HTTP (unencrypted connection)."
        )

        reasons.append(
            "HTTP does not encrypt the connection. "
            "Avoid entering passwords or payment information."
        )

    elif parsed.scheme.lower() == "https":
        indicators.append("The URL uses HTTPS.")

        reasons.append(
            "HTTPS encrypts data in transit, but it does not "
            "prove that the website itself is trustworthy."
        )

    # IP address instead of domain
    try:
        ipaddress.ip_address(hostname)

        score += 25

        indicators.append(
            "The hostname is an IP address rather than a domain name."
        )

        reasons.append(
            "The website uses an IP address directly instead of "
            "a normal domain name. This can be suspicious."
        )

    except ValueError:
        pass

    # URL contains @
    if "@" in parsed.netloc:
        score += 20

        indicators.append(
            "The URL contains an @ character in its network location."
        )

        reasons.append(
            "The @ character can be used to make a misleading URL."
        )

    # URL length
    if len(url) > 120:
        score += 10

        indicators.append(
            f"The URL is unusually long ({len(url)} characters)."
        )

        reasons.append(
            "Long URLs can hide misleading or complicated destinations."
        )

    # Suspicious words
    suspicious_words = [
        "login",
        "verify",
        "account",
        "password",
        "secure",
        "update",
        "banking",
        "wallet",
        "signin",
        "confirm"
    ]

    found_words = [
        word for word in suspicious_words
        if word in url.lower()
    ]

    if found_words:
        points = min(20, 10 + (len(found_words) - 1) * 3)
        score += points

        indicators.append(
            "The URL contains potentially sensitive-action keywords."
        )

        reasons.append(
            "Suspicious keywords detected: "
            + ", ".join(found_words)
            + ". These words can appear in legitimate websites too."
        )

    # Excessive subdomains
    subdomain_count = max(0, len(hostname.split(".")) - 2)

    if subdomain_count >= 3:
        score += 10

        indicators.append(
            f"The hostname contains {subdomain_count} subdomains."
        )

        reasons.append(
            "Multiple subdomains can make a domain harder to read. "
            "Check the actual registered domain carefully."
        )

    # Punycode / internationalised domain
    if "xn--" in hostname:
        score += 15

        indicators.append(
            "The hostname contains a punycode label."
        )

        reasons.append(
            "The hostname contains a punycode label. "
            "Check carefully for look-alike characters."
        )

    # URL shorteners
    shorteners = [
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "cutt.ly",
        "shorturl.at"
    ]

    if hostname in shorteners:
        score += 15

        indicators.append(
            "The URL uses a recognised URL-shortening service."
        )

        reasons.append(
            "Shortened URLs hide the final destination. "
            "Check the destination before visiting."
        )

    # Unusual port
    try:
        port = parsed.port

        if port and port not in (80, 443):
            score += 10

            indicators.append(
                f"The URL uses a non-standard port ({port})."
            )

            reasons.append(
                "The URL uses a non-standard network port."
            )

    except ValueError:
        score += 15
        indicators.append("The URL contains an invalid port.")
        reasons.append("The URL contains an invalid port number.")

    return {
        "score": min(score, 100),
        "reasons": reasons,
        "indicators": indicators,
        "protocol": parsed.scheme.lower(),
        "hostname": hostname
    }


# --------------------------------------------------
# RISK CLASSIFICATION
# --------------------------------------------------


def classify_risk(
    malicious,
    suspicious,
    harmless,
    undetected,
    structure_score
):
    """
    Combine VirusTotal detections with local URL indicators.
    Harmless and undetected counts are evidence,
    not proof that a URL is safe.
    """

    score = structure_score
    reasons = []

    # VirusTotal malicious detections
    if malicious > 0:
        score += 70
        reasons.append(
            f"{malicious} VirusTotal security engine(s) "
            "detected the URL as malicious."
        )

    # VirusTotal suspicious detections
    if suspicious > 0:
        score += 35
        reasons.append(
            f"{suspicious} VirusTotal security engine(s) "
            "marked the URL as suspicious."
        )

    # Keep score within 0-100
    score = min(score, 100)

    # Risk classification
    if malicious > 0 or score >= 60:
        risk = "High Risk"
        safe = False
        recommendation = "Avoid visiting this URL."

    elif suspicious > 0 or score >= 10:
        risk = "Medium Risk"
        safe = False
        recommendation = (
            "Exercise caution with this URL. "
            "Review its security indicators before visiting."
        )

    else:
        risk = "Low Risk"
        safe = True
        recommendation = (
            "No significant warning indicators were found. "
            "Remain cautious."
        )

    # Explain harmless detections
    if harmless > 0:
        reasons.append(
            f"{harmless} security engines classified "
            "the URL as harmless."
        )

    # Explain undetected results
    if undetected > 0:
        reasons.append(
            f"{undetected} security engines did not "
            "provide a detection verdict."
        )

    # Ensure the explanation is never empty
    if not reasons:
        reasons.append(
            "No additional threat information was returned."
        )

    # Return classification results
    return {
        "risk": risk,
        "safe": safe,
        "score": score,
        "reasons": reasons,
        "recommendation": recommendation
    }


# --------------------------------------------------
# VIRUSTOTAL SCANNING
# --------------------------------------------------

def scan_with_virustotal(url):

    headers = {
        "x-apikey": VT_API_KEY,
        "accept": "application/json"
    }

    # Submit URL for scanning
    response = requests.post(
        VT_URL,
        headers=headers,
        data={"url": url},
        timeout=20
    )

    response.raise_for_status()

    response_data = response.json()

    analysis_id = (
        response_data.get("data", {}).get("id")
    )

    if not analysis_id:
        raise RuntimeError(
            "VirusTotal did not return an analysis ID."
        )

    # Retrieve analysis
    analysis_url = (
        f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
    )

    
    # Check VirusTotal analysis up to 10 times
    for attempt in range(30):

        time.sleep(2)

        analysis_response = requests.get(
            analysis_url,
            headers=headers,
            timeout=10
        )

        analysis_response.raise_for_status()

        analysis_data = analysis_response.json()

        attributes = (
            analysis_data.get("data", {}).get("attributes", {})
        )

        status = attributes.get("status")

        if status == "completed":
            return attributes.get("stats", {})

        if status == "failed":
            raise RuntimeError(
                "VirusTotal analysis failed."
            )

    # Analysis is still processing
    return None


# --------------------------------------------------
# MAIN URL CHECK API
# --------------------------------------------------

@app.route("/check-url", methods=["POST"])
def check_url():

    data = request.get_json(silent=True) or {}

    url = str(data.get("url", "")).strip()

    # Check empty URL
    if not url:
        return jsonify({
            "error": "URL is required"
        }), 400

    # Validate URL
    parsed = urlparse(url)

    if (
        parsed.scheme not in ("http", "https")
        or not parsed.hostname
        or any(char.isspace() for char in url)
        or parsed.username is not None
        or parsed.password is not None
    ):
        return jsonify({
            "error": "Please enter a valid HTTP or HTTPS URL"
        }), 400

    # Check API key
    if not VT_API_KEY:
        return jsonify({
            "error": "VirusTotal API key is missing. Check your .env file."
        }), 500

    # Local URL analysis
    structure = analyze_url_structure(url)

    try:

        # VirusTotal scan
        stats = scan_with_virustotal(url)

        # Pending result
        if stats is None:

            return jsonify({
                "url": url,
                "status": "queued",
                "risk": "Analysis Pending",
                "safe": False,
                "score": structure["score"],
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "reasons": structure["reasons"],
                "indicators": structure["indicators"],
                "recommendation": (
                    "VirusTotal is still processing this URL. "
                    "Please try again shortly."
                ),
                "hostname": structure["hostname"],
                "protocol": structure["protocol"]
            }), 200

        # VirusTotal statistics
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        # Risk classification
        classification = classify_risk(
            malicious,
            suspicious,
            harmless,
            undetected,
            structure["score"]
        )

        # Final result
        return jsonify({

            "url": url,
            "status": "completed",

            "risk": classification["risk"],
            "safe": classification["safe"],
            "score": classification["score"],

            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,

            "reasons": (
                structure["reasons"]
                + classification["reasons"]
            ),

            "indicators": structure["indicators"],

            "recommendation": classification["recommendation"],

            "hostname": structure["hostname"],
            "protocol": structure["protocol"]

        }), 200

    except requests.exceptions.HTTPError as error:

        status_code = (
            error.response.status_code
            if error.response is not None
            else 502
        )

        if status_code == 429:
            message = (
                "VirusTotal API rate limit reached. "
                "Please wait before scanning again."
            )

        elif status_code in (401, 403):
            message = (
                "VirusTotal rejected the API key. "
                "Check your .env configuration and API permissions."
            )

        else:
            message = (
                f"VirusTotal API returned HTTP {status_code}."
            )

        return jsonify({
            "error": message
        }), 502

    except requests.exceptions.RequestException:

        return jsonify({
            "error": (
                "Could not connect to VirusTotal. "
                "Check your internet connection."
            )
        }), 502

    except Exception:

        app.logger.exception("URL scanning failed")

        return jsonify({
            "error": (
                "URL scanning failed. "
                "Check the backend terminal for details."
            )
        }), 500


# --------------------------------------------------
# START FLASK SERVER
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="0.0.0.0",
        port=PORT,
        debug=False
    )
