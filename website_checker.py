import requests
import socket
import ipaddress
from urllib.parse import urlparse, urljoin


def validate_public_url(url):
    """
    Check that the URL points to a public internet address.
    Blocks localhost, private IPs and internal network addresses.
    """

    try:
        parsed = urlparse(url)

        if parsed.scheme not in ("http", "https"):
            return False, "Only HTTP and HTTPS URLs are allowed."

        hostname = parsed.hostname

        if not hostname:
            return False, "Invalid website address."

        # Block localhost
        if hostname.lower() in ("localhost", "localhost.localdomain"):
            return False, "Localhost addresses are blocked."

        # Resolve hostname and check IP addresses
        addresses = socket.getaddrinfo(
            hostname, None, type=socket.SOCK_STREAM
        )

        if not addresses:
            return False, "Website address could not be resolved."

        for address in addresses:
            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                return False, "Private or internal IP addresses are blocked."

        return True, "URL is allowed."

    except Exception:
        return False, "Invalid or unreachable website address."


def inspect_website(url):

    result = {
        "website_status": "Unknown",
        "http_status": "Not Available",
        "final_url": url,
        "response_time": "Not Available",
        "redirects": 0,
        "inspection_error": None
    }

    try:
        if not url.startswith(("http://", "https://")):
            url = "https://" + url

        current_url = url
        redirect_count = 0

        session = requests.Session()
        session.trust_env = False

        headers = {
            "User-Agent": "CyberShield-Security-Scanner/1.0"
        }

        while True:

            allowed, message = validate_public_url(current_url)

            if not allowed:
                result["inspection_error"] = message
                result["website_status"] = "Blocked"
                break

            import time
            start_time = time.time()

            response = session.get(
                current_url,
                headers=headers,
                timeout=8,
                allow_redirects=False,
                stream=True
            )

            response_time = round(time.time() - start_time, 2)

            result["http_status"] = response.status_code
            result["response_time"] = str(response_time) + " seconds"

            if response.is_redirect or response.is_permanent_redirect:

                location = response.headers.get("Location")

                response.close()

                if not location:
                    result["inspection_error"] = "Redirect location missing."
                    break

                if redirect_count >= 5:
                    result["inspection_error"] = "Too many redirects."
                    break

                current_url = urljoin(current_url, location)
                redirect_count += 1
                continue

            if 200 <= response.status_code < 400:
                result["website_status"] = "Reachable"
            else:
                result["website_status"] = "Server Error / Restricted"

            response.close()
            break

        result["final_url"] = current_url
        result["redirects"] = redirect_count

        session.close()

    except requests.exceptions.SSLError:
        result["website_status"] = "SSL Error"
        result["inspection_error"] = "SSL certificate verification failed."

    except requests.exceptions.Timeout:
        result["website_status"] = "Timeout"
        result["inspection_error"] = "Website took too long to respond."

    except requests.exceptions.ConnectionError:
        result["website_status"] = "Unreachable"
        result["inspection_error"] = "Could not connect to website."

    except Exception as error:
        result["website_status"] = "Error"
        result["inspection_error"] = str(error)

    return result