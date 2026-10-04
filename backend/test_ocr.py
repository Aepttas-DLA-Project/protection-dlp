import requests
import json
import base64
import os

BASE_URL = "http://127.0.0.1:8000/api/v1"
HEADERS = {"X-API-Key": "aepttas-shield-secret-internship-key"}

def test_ocr():
    print("Testing OCR & Image Classification...")
    
    image_path = "sample_screenshot.jpg"
    
    if os.path.exists(image_path):
        print(f"Reading real image: {image_path}")
        with open(image_path, "rb") as img_file:
            image_data = img_file.read()
    else:
        print(f"ERROR: '{image_path}' not found! No mock data allowed in production mode.")
        print("Please place a real image named 'sample_screenshot.jpg' in the backend folder to test real-time OCR.")
        exit(1)
        
    b64_image = base64.b64encode(image_data).decode('utf-8')
    
    ocr_payload = {
        "user_id": "analyst@company.com",
        "image_name": "screenshot_123.jpg",
        "base64_image": b64_image
    }
    
    res = requests.post(f"{BASE_URL}/ocr/process_image", headers=HEADERS, json=ocr_payload)
    
    print("\nAPI Response:")
    print(json.dumps(res.json(), indent=2))

if __name__ == "__main__":
    test_ocr()
