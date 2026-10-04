import requests
import time
import base64

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def print_result(module, res):
    print(f"\n[{module}] Status: {res.status_code}")
    if res.status_code == 200:
        data = res.json()
        print(f"Action: {data.get('action')}")
        print(f"Reason: {data.get('reason')}")
        if data.get('findings'):
            print(f"Findings: {data.get('findings')[0]['detector']}")

print("Starting End-to-End DLP Backend Demo...")

# 1. Test GenAI
print("\n--- 1. Testing GenAI Prompt ---")
res = requests.post(f"{BASE_URL}/genai/evaluate_prompt", headers=HEADERS, json={
    "user_id": "Employee-007",
    "destination_ai": "chatgpt.com",
    "application": "Browser",
    "prompt_text": "Please summarize this customer data: john.doe@example.com, 555-123-4567"
})
print_result("GenAI", res)
time.sleep(0.5)

# 2. Test Cloud/CASB
print("\n--- 2. Testing Cloud Upload ---")
res = requests.post(f"{BASE_URL}/cloud/evaluate_upload", headers=HEADERS, json={
    "user_id": "Employee-007",
    "destination_url": "personal-dropbox.com",
    "file_name": "passwords.txt",
    "extracted_text": "Here is my secret AWS key: AKIA1234567890ABCDEF"
})
print_result("Cloud", res)
time.sleep(0.5)

# 3. Test Email
print("\n--- 3. Testing Email DLP ---")
res = requests.post(f"{BASE_URL}/email/evaluate_email", headers=HEADERS, json={
    "sender": "employee007@corp.com",
    "recipients": ["hacker@gmail.com"],
    "subject": "Patient Data",
    "body_text": "Patient has Medicare ID: 123-45-6789-A",
    "attachments": []
})
print_result("Email", res)
time.sleep(0.5)

# 4. UEBA Risk Scores
print("\n--- 4. Checking UEBA Risk Engine ---")
res = requests.get(f"{BASE_URL}/ueba/risk_scores", headers=HEADERS)
if res.status_code == 200:
    scores = res.json().get("risk_scores", [])
    print(f"\n[UEBA] Top Riskiest User:")
    if scores:
        top_user = scores[0]
        print(f"User: {top_user['user_id']}")
        print(f"Risk Score: {top_user['risk_score']}")
        print(f"Risk Level: {top_user['risk_level']}")
        print(f"Modules Triggered: {top_user['active_modules']}")
        print(f"Total Violations: {top_user['total_incidents']}")

print("\n--- 5. Testing Policy Sync (Rust Agent Offline Rules) ---")
res = requests.get(f"{BASE_URL}/policies/sync", headers=HEADERS)
if res.status_code == 200:
    data = res.json()
    print(f"\n[PolicySync] Downloaded {len(data['rules'])} compliance templates.")
    print(f"Example rule: {data['rules'][0]['name']} -> {data['rules'][0]['frameworks']}")

print("\nDemo Complete! The SOC Dashboard is fully populated.")
