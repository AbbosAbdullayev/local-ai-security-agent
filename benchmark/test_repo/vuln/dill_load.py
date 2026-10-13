import dill, sys
obj = dill.load(open(sys.argv[1], "rb"))          # VULN
