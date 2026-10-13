import os, requests
API_KEY = os.getenv("API_KEY")                    # SAFE: from env
requests.get("https://api.example.com", headers={"Authorization": API_KEY})
