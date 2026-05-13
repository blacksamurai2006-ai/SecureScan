import requests
from urllib.parse import urlparse
from typing import Dict, Any


def scan_site(url: str) -> Dict[str, Any]:
    result = {
        "url": url,
        "reachable": False,
        "status_code": None,
        "https": False,
        "headers": {
            "Content-Security-Policy": False,
            "Strict-Transport-Security": False,
            "X-Frame-Options": False,
        },
        "response_time_ms": None,
        "redirect_url": None,
    }

    parsed = urlparse(url)
    result["https"] = parsed.scheme.lower() == "https"

    try:
        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            headers={"User-Agent": "SecureScan/1.0 Security Audit Bot"}
        )
        result["reachable"] = True
        result["status_code"] = response.status_code
        result["response_time_ms"] = round(response.elapsed.total_seconds() * 1000, 2)

        if response.url != url:
            result["redirect_url"] = response.url

        headers = response.headers

        csp_value = headers.get("Content-Security-Policy", None)
        result["headers"]["Content-Security-Policy"] = csp_value is not None
        result["headers"]["Content-Security-Policy-value"] = csp_value

        hsts_value = headers.get("Strict-Transport-Security", None)
        result["headers"]["Strict-Transport-Security"] = hsts_value is not None
        result["headers"]["Strict-Transport-Security-value"] = hsts_value

        xfo_value = headers.get("X-Frame-Options", None)
        result["headers"]["X-Frame-Options"] = xfo_value is not None
        result["headers"]["X-Frame-Options-value"] = xfo_value

        result["headers"]["X-Content-Type-Options"] = headers.get("X-Content-Type-Options") is not None
        result["headers"]["Referrer-Policy"] = headers.get("Referrer-Policy") is not None
        result["headers"]["Permissions-Policy"] = headers.get("Permissions-Policy") is not None

    except requests.exceptions.SSLError:
        result["reachable"] = True
        result["ssl_error"] = True
        result["https"] = False
    except requests.exceptions.ConnectionError:
        result["reachable"] = False
        result["error"] = "Connection refused or DNS resolution failed"
    except requests.exceptions.Timeout:
        result["reachable"] = False
        result["error"] = "Request timed out after 10 seconds"
    except requests.exceptions.RequestException as e:
        result["reachable"] = False
        result["error"] = str(e)

    score, issues, recommendations = calculate_score(result)
    result["score"] = score
    result["issues"] = issues
    result["recommendations"] = recommendations

    return result


def calculate_score(data: Dict[str, Any]):
    score = 100
    issues = []
    recommendations = []

    if not data["reachable"]:
        return 0, ["Site is unreachable"], ["Ensure the site is online and accessible"]

    if not data["https"]:
        score -= 30
        issues.append("Site does not use HTTPS")
        recommendations.append("Enable HTTPS with a valid TLS certificate (e.g., Let's Encrypt)")

    headers = data.get("headers", {})

    if not headers.get("Content-Security-Policy", False):
        score -= 20
        issues.append("Missing Content-Security-Policy header")
        recommendations.append(
            "Add a Content-Security-Policy header to prevent XSS and data injection attacks. "
            "Example: Content-Security-Policy: default-src 'self'"
        )

    if not headers.get("Strict-Transport-Security", False):
        score -= 20
        issues.append("Missing Strict-Transport-Security (HSTS) header")
        recommendations.append(
            "Add Strict-Transport-Security header to enforce HTTPS connections. "
            "Example: Strict-Transport-Security: max-age=31536000; includeSubDomains"
        )

    if not headers.get("X-Frame-Options", False):
        score -= 10
        issues.append("Missing X-Frame-Options header")
        recommendations.append(
            "Add X-Frame-Options header to prevent clickjacking attacks. "
            "Example: X-Frame-Options: DENY or SAMEORIGIN"
        )

    if not headers.get("X-Content-Type-Options", False):
        score -= 5
        issues.append("Missing X-Content-Type-Options header")
        recommendations.append(
            "Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing attacks"
        )

    if not headers.get("Referrer-Policy", False):
        score -= 5
        issues.append("Missing Referrer-Policy header")
        recommendations.append(
            "Add Referrer-Policy header to control referrer information. "
            "Example: Referrer-Policy: strict-origin-when-cross-origin"
        )

    if not headers.get("Permissions-Policy", False):
        score -= 5
        issues.append("Missing Permissions-Policy header")
        recommendations.append(
            "Add Permissions-Policy header to control browser features. "
            "Example: Permissions-Policy: geolocation=(), microphone=()"
        )

    score = max(0, score)

    if not issues:
        issues.append("No major security issues detected")
        recommendations.append("Continue monitoring your security headers regularly")

    return score, issues, recommendations
