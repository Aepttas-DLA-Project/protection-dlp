import requests
import json

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def test_email_routing():
    print("Testing Email Gateway Routing Logic...")
    
    # Test Case 1: Clean body, Sensitive attachment
    print("\n1. Testing Clean Body + Sensitive Attachment (Should STRIP)")
    strip_payload = {
        "sender": "alice@company.com",
        "recipients": ["external-client@gmail.com"],
        "subject": "Here are the files",
        "body_text": "Please find the requested public files attached. Let me know if you need anything else.",
        "attachment_texts": [
            "Company Logo (clean)",
            "Secret M&A details for Project Falcon. CONFIDENTIAL."
        ]
    }
    res = requests.post(f"{BASE_URL}/email/evaluate_email", headers=HEADERS, json=strip_payload)
    print(f"Action: {res.json().get('action')}")
    print(f"Stripped Attachments: {res.json().get('stripped_attachments')}")
    
    # Test Case 2: Sensitive body
    print("\n2. Testing Sensitive Body (Should QUARANTINE)")
    quar_payload = {
        "sender": "bob@company.com",
        "recipients": ["hacker@evil.com"],
        "subject": "Secret AWS Keys",
        "body_text": "Here is the master AWS Key: AKIA0000000000000000. Do not share.",
        "attachment_texts": []
    }
    res = requests.post(f"{BASE_URL}/email/evaluate_email", headers=HEADERS, json=quar_payload)
    print(f"Action: {res.json().get('action')}")

if __name__ == "__main__":
    test_email_routing()
