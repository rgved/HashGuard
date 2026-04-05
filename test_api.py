import os
import json
import urllib.request
import urllib.error
import time
from core.alert_notifier import load_env_file

def test_groq_api():
    print("=== Groq API Test Script ===")
    
    # Load API key
    env_values = load_env_file()
    groq_api_key = os.getenv("GROQ_API_KEY") or env_values.get("GROQ_API_KEY", "")

    if not groq_api_key:
        print("[-] Error: GROQ_API_KEY not found in .env file.")
        print("[-] Please ensure your .env file has: GROQ_API_KEY=your_key_here")
        return

    print("[+] GROQ_API_KEY found.")
    
    url = "https://api.groq.com/openai/v1/chat/completions"
    headers = {
        "Authorization": f"Bearer {groq_api_key}",
        "Content-Type": "application/json",
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36"
    }
    
    # A simple test prompt
    messages = [
        {"role": "system", "content": "You are a helpful test assistant for HashGuard."},
        {"role": "user", "content": "Please reply with exactly: 'API connection successful!' and nothing else."}
    ]
    
    data = {
        "model": "meta-llama/llama-4-scout-17b-16e-instruct",
        "messages": messages,
        "temperature": 0.7
    }
    
    print(f"[+] Sending request to {url}")
    print(f"[+] Model: {data['model']}")
    print("[+] Waiting for response...\n")
    
    start_time = time.time()
    try:
        req = urllib.request.Request(url, data=json.dumps(data).encode("utf-8"), headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=15) as response:
            elapsed = time.time() - start_time
            print(f"[+] Response received in {elapsed:.2f} seconds.")
            print(f"[+] Status Code: {response.getcode()}")
            
            result = json.loads(response.read().decode("utf-8"))
            reply = result["choices"][0]["message"]["content"]
            
            print("\n--- API Response Target ---")
            print(reply)
            print("---------------------------\n")
            print("[+] Test completed successfully!")
            
    except urllib.error.HTTPError as e:
        elapsed = time.time() - start_time
        print(f"[-] HTTP Error after {elapsed:.2f} seconds: {e.code} {e.reason}")
        try:
            error_details = e.read().decode('utf-8')
            print(f"[-] Error details:\n{error_details}")
        except Exception:
            pass
    except urllib.error.URLError as e:
        elapsed = time.time() - start_time
        print(f"[-] URL Error after {elapsed:.2f} seconds: {e.reason}")
    except Exception as e:
        print(f"[-] Unexpected Error: {type(e).__name__} - {e}")

if __name__ == "__main__":
    test_groq_api()
