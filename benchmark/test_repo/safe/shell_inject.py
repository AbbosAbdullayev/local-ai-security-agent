import subprocess, sys
path = sys.argv[1]
subprocess.run(["convert", path, "out.png"])      # SAFE: no shell
