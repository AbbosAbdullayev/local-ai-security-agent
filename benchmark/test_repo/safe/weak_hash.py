import hashlib, os, sys
salt = os.urandom(16)
digest = hashlib.pbkdf2_hmac("sha256", sys.argv[1].encode(), salt, 100000)  # SAFE
