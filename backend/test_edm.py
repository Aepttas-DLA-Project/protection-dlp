import requests
import json
import time

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

# 1. Create a mock CSV representing a highly sensitive customer database
csv_data = """First Name,Last Name,Secret ID,Account Balance
Jane,Doe,JANE-SECRET-999,1000000
John,Smith,JOHN-SMITH-777,500
Alice,Wonderland,ALICE-W-123,99999
"""

def test_edm():
    print("1. Uploading Customer CSV to EDM Engine...")
    files = {"file": ("customers.csv", csv_data, "text/csv")}
    res = requests.post(f"{BASE_URL}/edm/upload", headers=HEADERS, files=files)
    print(f"Upload Response: {res.json()}\n")
    
    time.sleep(1)
    
    print("2. Testing Exact Data Match via Email Payload (Should hit JANE-SECRET-999)")
    email_payload = {
        "event_id": "test-edm-1",
        "timestamp": "2026-09-12T00:00:00Z",
        "event_type": "FILE_MODIFIED", # Mocking a file scan for testing detector
        "severity": "LOW",
        "metadata": {
            "subject": "Customer Export",
            "body": "Hey, I am exporting the customer database. Jane's secret ID is JANE-SECRET-999 and she has a million dollars."
        }
    }
    
    # We can test via the Cloud upload API which directly calls the detector
    upload_payload = {
        "file_name": "export.txt",
        "cloud_provider": "Google Drive",
        "file_content_base64": "SGV5LCBJIGFtIGV4cG9ydGluZyB0aGUgY3VzdG9tZXIgZGF0YWJhc2UuIEphbmUncyBzZWNyZXQgSUQgaXMgSkFORS1TRUNSRVQtOTk5IGFuZCBzaGUgaGFzIGEgbWlsbGlvbiBkb2xsYXJzLg==" # Base64 of the above body
    }
    
    print("Submitting to Cloud API...")
    res = requests.post(f"{BASE_URL}/cloud/upload", headers=HEADERS, json=upload_payload)
    print(f"Detection Result: {json.dumps(res.json(), indent=2)}")

if __name__ == "__main__":
    test_edm()
