from flask import Flask, render_template, request
from dotenv import load_dotenv

load_dotenv()
from detector import analyze_url
from website_checker import inspect_website
from ssl_checker import check_ssl
from threat_checker import check_threat_database
from virustotal_checker import check_virustotal

app = Flask(__name__)

scan_history = []


@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    website = ""

    if request.method == "POST":

        website = request.form.get("url", "").strip()

        if website:

            # Add HTTPS if scheme is missing
            scan_url = website

            if not scan_url.startswith(("http://", "https://")):
                scan_url = "https://" + scan_url

            # 1. Basic URL analysis
            result = analyze_url(scan_url)

            # 2. Website inspection
            result["website_check"] = inspect_website(scan_url)

            # 3. SSL certificate check
            result["ssl_check"] = check_ssl(scan_url)

            # 4. URLhaus threat database
            result["threat_check"] = check_threat_database(scan_url)

            # 5. VirusTotal scan
            result["virustotal"] = check_virustotal(scan_url)

            # Scan history
            scan_history.insert(0, {
                "website": website,
                "status": result["status"],
                "risk_score": result["risk_score"]
            })

            # Keep only latest 10 scans
            del scan_history[10:]

    return render_template(
        "index.html",
        result=result,
        website=website,
        history=scan_history
    )


if __name__ == "__main__":
    app.run(debug=True)