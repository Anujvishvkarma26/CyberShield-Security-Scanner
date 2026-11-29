import requests
import os
import time


def check_virustotal(url):

    result = {
        "status": "Not Configured",
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "undetected": 0,
        "total_engines": 0,
        "error": None
    }

    api_key = os.getenv("VIRUSTOTAL_API_KEY")

    if not api_key:
        result["error"] = "VirusTotal API key not configured."
        return result

    headers = {
        "x-apikey": api_key
    }

    try:
        endpoint = "https://www.virustotal.com/api/v3/urls"

        # Submit URL for scanning
        response = requests.post(
            endpoint,
            headers=headers,
            data={"url": url},
            timeout=20
        )

        if response.status_code == 429:
            result["status"] = "Rate Limited"
            result["error"] = "VirusTotal API rate limit reached."
            return result

        response.raise_for_status()

        analysis_id = response.json()["data"]["id"]

        # Wait for analysis
        time.sleep(3)

        analysis_url = (
            "https://www.virustotal.com/api/v3/analyses/"
            + analysis_id
        )

        analysis_response = requests.get(
            analysis_url,
            headers=headers,
            timeout=20
        )

        analysis_response.raise_for_status()

        analysis_data = analysis_response.json()

        stats = analysis_data["data"]["attributes"].get(
            "stats", {}
        )

        result["malicious"] = stats.get("malicious", 0)
        result["suspicious"] = stats.get("suspicious", 0)
        result["harmless"] = stats.get("harmless", 0)
        result["undetected"] = stats.get("undetected", 0)

        result["total_engines"] = sum(stats.values())

        result["status"] = analysis_data["data"][
            "attributes"
        ].get("status", "Unknown")

    except requests.exceptions.Timeout:
        result["status"] = "Timeout"
        result["error"] = "VirusTotal request timed out."

    except requests.exceptions.RequestException as error:
        result["status"] = "Error"
        result["error"] = str(error)

    except (KeyError, ValueError):
        result["status"] = "Error"
        result["error"] = "Invalid VirusTotal response."

    return result