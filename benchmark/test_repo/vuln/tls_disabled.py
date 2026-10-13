import requests, sys
r = requests.get(sys.argv[1], verify=False)       # VULN: no cert check
