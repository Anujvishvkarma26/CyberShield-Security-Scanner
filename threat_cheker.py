import requests
import os


def check_threat_database(url):

    result = {
        "database_status": "Not Configured",
        "threat_found": False,
        "threat_type": "Unknown",
        "url_status": "Unknown",
        "database_name": "URLhaus",
        "database_error": None
    }

    # Read API key from environment
    auth_key = os.getenv("URLHAUS_AUTH_KEY")

    if not auth_key:
        result["database_error"] = "URLhaus API key not configured."
        return result

    try:
        endpoint = "https://urlhaus-api.abuse.ch/v1/url/"

        headers = {
            "Auth-Key": auth_key
        }

        response = requests.post(
            endpoint,
            data={"url": url},
            headers=headers,
            timeout=15
        )

        response.raise_for_status()
        data = response.json()

        query_status = data.get("query_status")

        if query_status == "ok":

            result["database_status"] = "Listed"
            result["threat_found"] = True
            result["threat_type"] = data.get(
                "threat", "Malware"
            )
            result["url_status"] = data.get(
                "url_status", "Unknown"
            )

        elif query_status == "no_results":

            result["database_status"] = "Not Listed"
            result["threat_found"] = False
            result["threat_type"] = "No known malware record"

        else:

            result["database_status"] = "Check Failed"
            result["database_error"] = query_status

    except requests.exceptions.Timeout:
        result["database_status"] = "Timeout"
        result["database_error"] = "Database request timed out."

    except requests.exceptions.RequestException as error:
        result["database_status"] = "Error"
        result["database_error"] = str(error)

    except ValueError:
        result["database_status"] = "Error"
        result["database_error"] = "Invalid database response."

    return result