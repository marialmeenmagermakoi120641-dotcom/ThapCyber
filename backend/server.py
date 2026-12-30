
import os
import sqlite3
import time
import ipaddress
import re

import requests
from dotenv import load_dotenv
from flask import Flask, request, jsonify
from flask_bcrypt import Bcrypt
from itsdangerous import URLSafeTimedSerializer, BadSignature, SignatureExpired
from database import init_db, get_db_connection
from urllib.parse import urlparse


# --------------------------------------------------
# CONFIGURATION
# --------------------------------------------------

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

app = Flask(__name__)
app.config["SECRET_KEY"] = os.getenv("APP_SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError("APP_SECRET_KEY is missing from .env")

bcrypt = Bcrypt(app)
token_serializer = URLSafeTimedSerializer(
    app.config["SECRET_KEY"],
    salt="thapcyber-auth"
)
VT_API_KEY = os.getenv("VT_API_KEY")
VT_URL = "https://www.virustotal.com/api/v3/urls"

PORT = 5001



# ------------------------------
# USER REGISTRATION
# ------------------------------

@app.route("/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    name = data.get("name")
    email = data.get("email")
    password = data.get("password")

    if not all(isinstance(value, str) for value in [name, email, password]):
        return jsonify({"error": "Valid name, email and password are required."}), 400

    name = name.strip()
    email = email.strip().lower()

    if not name or not email or not password:
        return jsonify({"error": "All fields are required."}), 400

    if len(password) < 8:
        return jsonify({"error": "Password must be at least 8 characters."}), 400

    if len(password.encode("utf-8")) > 72:
        return jsonify({"error": "Password must not exceed 72 characters."}), 400

    if "@" not in email or "." not in email.split("@")[-1]:
        return jsonify({"error": "Enter a valid email address."}), 400

    password_hash = bcrypt.generate_password_hash(password).decode("utf-8")

    connection = get_db_connection()

    try:
        connection.execute(
            """
            INSERT INTO users (name, email, password_hash)
            VALUES (?, ?, ?)
            """,
            (name, email, password_hash)
        )
        connection.commit()

        return jsonify({"message": "Account created successfully."}), 201

    except sqlite3.IntegrityError:
        return jsonify({"error": "This email is already registered."}), 409

    finally:
        connection.close()

# --------------------------------------------------
# USER LOGIN
# --------------------------------------------------

@app.route("/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    email = data.get("email")
    password = data.get("password")

    if not isinstance(email, str) or not isinstance(password, str):
        return jsonify({
            "error": "Valid email and password are required."
        }), 400

    email = email.strip().lower()

    if not email or not password:
        return jsonify({
            "error": "Email and password are required."
        }), 400

    connection = get_db_connection()

    try:
        user = connection.execute(
            "SELECT id, name, email, password_hash FROM users WHERE email = ?",
            (email,)
        ).fetchone()

        if not user or not user["password_hash"]:
            return jsonify({
                "error": "Invalid email or password."
            }), 401

        if not bcrypt.check_password_hash(
            user["password_hash"], password
        ):
            return jsonify({
                "error": "Invalid email or password."
            }), 401

        token = token_serializer.dumps({
            "user_id": user["id"]
        })

        return jsonify({
            "message": "Login successful.",
            "token": token,
            "user": {
                "id": user["id"],
                "name": user["name"],
                "email": user["email"]
            }
        }), 200

    finally:
        connection.close()
        


# --------------------------------------------------
# TOKEN AUTHENTICATION
# --------------------------------------------------

def get_authenticated_user():
    auth_header = request.headers.get("Authorization", "")

    if not auth_header.startswith("Bearer "):
        return None

    token = auth_header.split(" ", 1)[1]

    try:
        token_data = token_serializer.loads(
            token,
            max_age=86400
        )
    except (BadSignature, SignatureExpired):
        return None

    connection = get_db_connection()

    try:
        user = connection.execute(
            "SELECT id, name, email FROM users WHERE id = ?",
            (token_data.get("user_id"),)
        ).fetchone()

        return user

    finally:
        connection.close() 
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
    if structure_score > 0:
        reasons.append(
            f"Local URL analysis contributed "
            f"{structure_score} points to the risk score."
        )
    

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

    elif suspicious > 0 or score >= 25:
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

def scan_with_virustotal(url, analysis_id=None):

    headers = {
        "x-apikey": VT_API_KEY,
        "accept": "application/json"
    }

    try:

        # Submit a new URL scan
        if not analysis_id:

            response = requests.post(
                VT_URL,
                headers=headers,
                data={"url": url},
                timeout=(10, 30)
            )

            response.raise_for_status()

            response_data = response.json()

            analysis_id = response_data.get(
                "data", {}
            ).get("id")

            if not analysis_id:
                raise RuntimeError(
                    "VirusTotal did not return an analysis ID."
                )

        # Retrieve existing analysis
        analysis_url = (
            f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
        )

        response = requests.get(
            analysis_url,
            headers=headers,
            timeout=(10, 30)
        )

        response.raise_for_status()

        analysis_data = response.json()

        attributes = (
            analysis_data.get("data", {}).get("attributes", {})
        )

        status = attributes.get("status")

        if status == "completed":

            return {
                "status": "completed",
                "analysis_id": analysis_id,
                "stats": attributes.get("stats", {})
            }

        if status == "failed":
            raise RuntimeError(
                "VirusTotal analysis failed."
            )

        return {
            "status": "queued",
            "analysis_id": analysis_id,
            "stats": {}
        }

    except requests.exceptions.Timeout:
        raise

    except requests.exceptions.ConnectionError:
        raise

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
    user = get_authenticated_user()

    if not user:
        return jsonify({
            "error": "Authentication required. Please log in again."
        }), 401

    # Local URL analysis
    structure = analyze_url_structure(url)

    try:

       
        # VirusTotal scan
        scan_result = scan_with_virustotal(url)

        # Pending result
        if scan_result["status"] == "queued":

            return jsonify({
                "url": url,
                "status": "queued",+
                "analysis_id": scan_result["analysis_id"],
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
                    "Please wait while the analysis completes."
                ),
                "hostname": structure["hostname"],
                "protocol": structure["protocol"]
            }), 200

        # Completed result
        stats = scan_result["stats"]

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
            "analysis_id": scan_result["analysis_id"],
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




# ==========================================
# VIRUSTOTAL ANALYSIS STATUS API
# ==========================================

@app.route("/check-status", methods=["POST"])
def check_status():
    data = request.get_json(silent=True) or {}

    url = str(data.get("url", "")).strip()
    analysis_id = str(data.get("analysis_id", "")).strip()

    if not url or not analysis_id:
        return jsonify({
            "error": "URL and analysis ID are required."
        }), 400

    if not VT_API_KEY:
        return jsonify({
            "error": "VirusTotal API key is missing."
        }), 500

    try:
        # Recheck the existing VirusTotal analysis
        scan_result = scan_with_virustotal(
            url,
            analysis_id=analysis_id
        )

        # Still processing
        if scan_result["status"] == "queued":
            return jsonify({
                "url": url,
                "status": "queued",
                "analysis_id": analysis_id,
                "risk": "Analysis Pending",
                "safe": False,
                "recommendation": (
                    "VirusTotal is still processing this URL. "
                    "Please wait."
                )
            }), 200

        # Analysis completed
        stats = scan_result["stats"]

        structure = analyze_url_structure(url)

        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        harmless = stats.get("harmless", 0)
        undetected = stats.get("undetected", 0)

        classification = classify_risk(
            malicious,
            suspicious,
            harmless,
            undetected,
            structure["score"]
        )

        return jsonify({
            "url": url,
            "status": "completed",
            "analysis_id": analysis_id,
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

    except requests.exceptions.RequestException:
        app.logger.exception("VirusTotal status check failed")
        return jsonify({
            "error": "Could not retrieve VirusTotal analysis."
        }), 502

    except Exception:
        app.logger.exception("Analysis status check failed")
        return jsonify({
            "error": "Could not complete the analysis status check."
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
