from agent import run_audit
import os

# 1. Fetch API key from environment variable or replace the string below.
# E.g., set GEMINI_API_KEY=AIzaSy... in your terminal before running.
MY_API_KEY = os.environ.get("GEMINI_API_KEY", "YOUR_API_KEY_HERE")

# 2. The code you want to audit
code_to_audit = """
import rsa

# Generate public and private keys
public_key, private_key = rsa.newkeys(1024)

def encrypt_data(message):
    return rsa.encrypt(message.encode(), public_key)
"""

# 3. Formulate your prompt to the agent
prompt = f"""
I am building a new financial application. 
Please audit the following code for quantum vulnerabilities:

```python
{code_to_audit}
```
"""

# 4. Call the agent
if MY_API_KEY == "YOUR_API_KEY_HERE":
    print("⚠️ Please open client_test.py and replace 'YOUR_API_KEY_HERE' with your actual Gemini API key, or set the GEMINI_API_KEY environment variable.")
else:
    print("Running audit... please wait.\\n")
    try:
        report = run_audit(
            user_message=prompt,
            session_id="client_session_1", # Use a unique ID to keep memory context across multiple calls
            api_key=MY_API_KEY,
            verbose=False                  # Set to True if you want to see the agent's internal tool calls
        )
        
        print("--- AUDIT REPORT ---")
        print(report)

    except Exception as e:
        print(f"An error occurred: {e}")
