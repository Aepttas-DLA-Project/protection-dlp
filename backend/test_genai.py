import requests
import json

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def test_genai_scrubbing():
    print("Testing GenAI Prompt Scrubbing & Context Injection...")
    
    prompt_payload = {
        "user_id": "alice@company.com",
        "application": "Browser",
        "destination_ai": "chat.openai.com",
        "prompt_text": "Can you review this code snippet for bugs? My AWS key is AKIA1234567890ABCDEF."
    }
    
    res = requests.post(f"{BASE_URL}/genai/evaluate_prompt", headers=HEADERS, json=prompt_payload)
    
    print("\nAPI Response:")
    print(json.dumps(res.json(), indent=2))

if __name__ == "__main__":
    test_genai_scrubbing()
