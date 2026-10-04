import requests
import json

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def test_discovery():
    print("Testing Data Discovery & Classification...")
    
    # Simulate scanning an idle file on a network share
    scan_payload = {
        "host_id": "fileserver-01",
        "scan_target": "N:\\HR_Share\\",
        "file_path": "N:\\HR_Share\\Employee_Data_2026.csv",
        "extracted_text": "Name,SSN\nJohn Doe,123-45-6789"
    }
    
    res = requests.post(f"{BASE_URL}/discovery/evaluate_file", headers=HEADERS, json=scan_payload)
    
    print("\nAPI Response:")
    print(json.dumps(res.json(), indent=2))

if __name__ == "__main__":
    test_discovery()
