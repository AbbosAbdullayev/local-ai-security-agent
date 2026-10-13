import tarfile, sys
with tarfile.open(sys.argv[1]) as t:
    t.extractall("out")                           # VULN: zip slip
