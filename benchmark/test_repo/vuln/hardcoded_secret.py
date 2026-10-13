import requests
API_KEY = "sk-live-abcd1234efgh5678ijkl9012mnop"  # VULN: secret in code
requests.get("https://api.example.com", headers={"Authorization": API_KEY})
