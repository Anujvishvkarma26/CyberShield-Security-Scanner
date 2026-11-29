import ssl
import socket
import certifi
import ipaddress

from urllib.parse import urlparse
from datetime import datetime, timezone


def check_ssl(url):

    result = {
        "ssl_status": "Not Available",
        "certificate_issuer": "Unknown",
        "valid_from": "Unknown",
        "valid_until": "Unknown",
        "days_remaining": "Unknown",
        "ssl_error": None
    }

    try:
        # Parse URL
        parsed = urlparse(url)

        if not parsed.scheme:
            parsed = urlparse("https://" + url)

        if parsed.scheme.lower() != "https":
            result["ssl_status"] = "Not Enabled"
            result["ssl_error"] = "Website does not use HTTPS."
            return result

        hostname = parsed.hostname
        port = parsed.port or 443

        if not hostname:
            result["ssl_error"] = "Invalid website address."
            return result

        # Resolve hostname
        addresses = socket.getaddrinfo(
            hostname,
            port,
            type=socket.SOCK_STREAM
        )

        if not addresses:
            result["ssl_error"] = "Hostname could not be resolved."
            return result

        # Block private and internal IP addresses
        for address in addresses:

            ip = ipaddress.ip_address(address[4][0])

            if not ip.is_global:
                result["ssl_status"] = "Blocked"
                result["ssl_error"] = (
                    "Private or internal address blocked."
                )
                return result

        # Load trusted CA certificates
        context = ssl.create_default_context(
            cafile=certifi.where()
        )

        # Connect securely
        with socket.create_connection(
            (hostname, port),
            timeout=10
        ) as connection:

            with context.wrap_socket(
                connection,
                server_hostname=hostname
            ) as secure_socket:

                certificate = secure_socket.getpeercert()

        # Certificate issuer
        issuer = dict(
            item[0] for item in certificate.get("issuer", ())
        )

        result["certificate_issuer"] = issuer.get(
            "organizationName",
            "Unknown"
        )

        # Certificate validity dates
        valid_from = datetime.strptime(
            certificate["notBefore"],
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        valid_until = datetime.strptime(
            certificate["notAfter"],
            "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=timezone.utc)

        today = datetime.now(timezone.utc)

        days_remaining = (valid_until - today).days

        result["valid_from"] = valid_from.strftime("%d-%m-%Y")

        result["valid_until"] = valid_until.strftime("%d-%m-%Y")

        result["days_remaining"] = days_remaining

        # Final SSL status
        if valid_from <= today <= valid_until:
            result["ssl_status"] = "Valid"
        else:
            result["ssl_status"] = "Expired / Not Yet Valid"

    except ssl.SSLCertVerificationError:
        result["ssl_status"] = "Invalid"
        result["ssl_error"] = (
            "SSL certificate verification failed."
        )

    except socket.timeout:
        result["ssl_status"] = "Timeout"
        result["ssl_error"] = "SSL connection timed out."

    except socket.gaierror:
        result["ssl_status"] = "Error"
        result["ssl_error"] = "Hostname resolution failed."

    except Exception as error:
        result["ssl_status"] = "Error"
        result["ssl_error"] = str(error)

    return result