import requests
import json

required_headers = [
    "Content-Security-Policy",
    "X-Frame-Options",
    "Strict-Transport-Security",
    "X-Content-Type-Options"
]

url = input("Enter target URL (with https://): ")

try:
    response = requests.get(url)
    headers = response.headers

    findings = []

    for header in required_headers:
        if header not in headers:
            findings.append({
                "missing_header": header,
                "risk": "Medium"
            })

    report = {
        "target": url,
        "status_code": response.status_code,
        "findings": findings
    }

    with open("security_report.json", "w") as file:
        json.dump(report, file, indent=4)

    print(json.dumps(report, indent=4))

except Exception as e:
    print(f"Error: {e}")