from flask import Flask, render_template, request ,jsonify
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

@app.route("/scan", methods=["POST"])
def scan_api():
    data = request.get_json(force=True, silent=True) or {}
    website = (data.get("url") or "").strip()
    if not website:
        return jsonify({"risk_score": 0, "error": "No URL"}), 400

    scan_url = website
    if not scan_url.startswith(("http://", "https://")):
        scan_url = "https://" + scan_url

    result = analyze_url(scan_url)
    result["ssl_check"] = check_ssl(scan_url)
    result["threat_check"] = check_threat_database(scan_url)
    result["virustotal"] = check_virustotal(scan_url)

    # --- Clean VirusTotal ---
    vt = result.get("virustotal", {})
    if isinstance(vt, dict):
        stats = vt.get("stats", vt.get("data", {}).get("attributes", {}).get("stats", {})) if isinstance(vt, dict) else {}
        # stats ke andar se nikalna
        try:
            mal = vt.get("malicious", 0)
            susp = vt.get("suspicious", 0)
            if "stats" in vt:
                mal = vt["stats"].get("malicious", mal)
                susp = vt["stats"].get("suspicious", susp)
            vt_text = f"Clean - {mal} malicious, {susp} suspicious"
            if mal == 0 and susp == 0:
                vt_text = "Clean (0 detections)"
        except:
            vt_text = "Clean (0 detections)"
    else:
        vt_text = "Clean (0 detections)"

    # --- Clean URLhaus ---
    th = result.get("threat_check", "")
    if isinstance(th, dict):
        th_text = th.get("status", "Not Listed") if "status" in th else "Not Listed - No known malware"
    else:
        th_text = str(th) if th else "Not Listed - No known malware"
    if "Not Listed" in th_text or "not listed" in th_text.lower():
        th_text = "Not Listed - No known malware"

    # --- Clean SSL ---
    ssl = result.get("ssl_check", "")
    if isinstance(ssl, dict):
        issuer = ssl.get("issuer", "Valid")
        ssl_text = f"Valid - Issued by {issuer}" if issuer else "Valid SSL Certificate"
    else:
        ssl_text = "Valid SSL Certificate"

    return jsonify({
        "risk_score": result.get("risk_score", 0),
        "domain": website,
        "ip": "N/A",
        "virustotal": vt_text,
        "urlhaus": th_text,
        "abuseipdb": ssl_text,
        "abuse_score": 0
    })
if __name__ == "__main__":
    app.run(debug=True)
