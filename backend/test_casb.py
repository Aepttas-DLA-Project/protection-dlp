import requests
import json

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def test_casb_webhook():
    print("Testing CASB Webhook Integration (Out-of-band Scanning)...")
    
    # Simulating a webhook sent from Google Drive when a user shares a file publicly
    webhook_payload = {
        "provider": "GOOGLE_WORKSPACE",
        "file_id": "1A2B3C4D5E6F",
        "file_name": "patient_records_Q3.docx",
        "owner_email": "dr.smith@hospital.org",
        "visibility": "public",
        "extracted_text": "Patient Name: John Doe\nCondition: Hypertension\nMedicare Number: 123-45-6789-A"
    }
    
    print("\n1. Simulating Google Drive Webhook for Publicly Shared File...")
    res = requests.post(f"{BASE_URL}/cloud/casb/webhook", headers=HEADERS, json=webhook_payload)
    
    print("\nAPI Response (Automated Remediation):")
    print(json.dumps(res.json(), indent=2))
    
    # 2. Test an internal file
    webhook_payload_internal = webhook_payload.copy()
    webhook_payload_internal["visibility"] = "internal"
    webhook_payload_internal["file_name"] = "patient_records_internal.docx"
    
    print("\n2. Simulating Google Drive Webhook for Internally Shared File...")
    res = requests.post(f"{BASE_URL}/cloud/casb/webhook", headers=HEADERS, json=webhook_payload_internal)
    print("\nAPI Response:")
    print(json.dumps(res.json(), indent=2))

if __name__ == "__main__":
    test_casb_webhook()
