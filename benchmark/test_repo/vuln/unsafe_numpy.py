import numpy as np, sys
arr = np.load(sys.argv[1], allow_pickle=True)     # VULN
