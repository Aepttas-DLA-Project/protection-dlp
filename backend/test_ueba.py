import requests
import json
import time

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def test_ueba():
    print("Testing UEBA Analytics (After-Hours & Channel Chaining)...")
    
    # Simulate a user copying sensitive data at 3 AM
    # We can inject events directly via the events ingest API
    
    events_payload = [
        {
            "event_id": "ueb-test-1",
            "timestamp": "2026-09-12T03:00:00Z", # 3 AM (After-hours)
            "event_type": "ANDROID_CLIPBOARD_COPIED", # Mobile module
            "severity": "HIGH",
            "hostname": "insider@company.com",
            "process_name": "NotesApp",
            "metadata": {"data": "confidential"}
        },
        {
            "event_id": "ueb-test-2",
            "timestamp": "2026-09-12T03:02:00Z", # 3:02 AM (Within 5 mins -> Chaining)
            "event_type": "PUBLIC_SHARE_CREATED", # Cloud module
            "severity": "CRITICAL",
            "hostname": "insider@company.com",
            "process_name": "Google Drive",
            "metadata": {"data": "confidential"}
        }
    ]
    
    print("\n1. Ingesting suspicious events...")
    # Using mobile endpoint for event 1
    requests.post(f"{BASE_URL}/mobile/events", headers=HEADERS, json=[events_payload[0]])
    # Using cloud endpoint for event 2
    requests.post(f"{BASE_URL}/cloud/events", headers=HEADERS, json=[events_payload[1]])
    
    print("\n2. Fetching UEBA Risk Scores...")
    res = requests.get(f"{BASE_URL}/ueba/risk_scores", headers=HEADERS)
    print(json.dumps(res.json(), indent=2))

if __name__ == "__main__":
    test_ueba()
