
import re
import ipaddress
from urllib.parse import urlparse


def analyze_url(url):

    risk_score = 0
    warnings = []

    # 1. Empty URL Check
    if not url or not url.strip():
        return {
            "status": "Invalid URL",
            "risk_score": 0,
            "warnings": ["Please enter a website URL"]
        }

    url = url.strip()

    # 2. Add HTTP if scheme is missing
    if "://" not in url:
        url = "http://" + url

    # 3. Parse URL
    try:
        parsed = urlparse(url)
        domain = parsed.hostname
    except ValueError:
        domain = None

    if not domain:
        return {
            "status": "Invalid URL",
            "risk_score": 0,
            "warnings": ["Invalid website address"]
        }

    domain = domain.lower()

    # 4. HTTPS Check
    if parsed.scheme.lower() != "https":
        risk_score += 15
        warnings.append("Website does not use HTTPS")

    # 5. IP Address Check
    try:
        ipaddress.ip_address(domain)
        risk_score += 30
        warnings.append("IP address used instead of domain")
    except ValueError:
        pass

    # 6. URL Length Check
    if len(url) > 75:
        risk_score += 10
        warnings.append("Unusually long URL")

    # 7. Suspicious Keywords
    suspicious_words = [
        "login", "verify", "update", "secure",
        "account", "banking", "password",
        "confirm", "signin", "wallet", "payment"
    ]

    for word in suspicious_words:
        if word in url.lower():
            risk_score += 5
            warnings.append("Suspicious keyword: " + word)

    # 8. @ Symbol Check
    if "@" in url:
        risk_score += 20
        warnings.append("URL contains @ symbol")

    # 9. Multiple Subdomains
    if len(domain.split(".")) > 3:
        risk_score += 15
        warnings.append("Multiple subdomains detected")

    # 10. Hyphen Check
    if domain.count("-") >= 2:
        risk_score += 10
        warnings.append("Multiple hyphens in domain")

    # 11. Punycode Check
    if "xn--" in domain:
        risk_score += 20
        warnings.append("Punycode domain detected")

    # 12. Encoded Characters Check
    if re.search(r"%[0-9a-fA-F]{2}", url):
        risk_score += 5
        warnings.append("Encoded characters detected")

    # Final Risk Score
    risk_score = min(risk_score, 100)

    # Classification
    if risk_score >= 50:
        status = "High Risk"
    elif risk_score >= 25:
        status = "Suspicious"
    else:
        status = "Low Risk"

    # Final Result
    return {
        "status": status,
        "risk_score": risk_score,
        "warnings": warnings
    }


# Main Program
if __name__ == "__main__":

    print("\n================================")
    print("       CYBERSHIELD SCANNER")
    print("================================")

    website = input("\nEnter Website URL: ")

    result = analyze_url(website)

    print("\n========== SCAN REPORT ==========")
    print("Website:", website)
    print("Status:", result["status"])
    print("Risk Score:", result["risk_score"], "/ 100")

    print("\nSecurity Warnings:")

    if result["warnings"]:
        for warning in result["warnings"]:
            print("-", warning)
    else:
        print("No suspicious URL indicators found.")

    print("\n================================")
    print("       SCAN COMPLETED")
    print("================================")
