import hashlib, sys
digest = hashlib.md5(sys.argv[1].encode()).hexdigest()   # VULN: md5 for password
