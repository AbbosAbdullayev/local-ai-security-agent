import os, sys
path = sys.argv[1]
os.system("convert " + path + " out.png")         # VULN: shell
