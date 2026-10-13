import pickle, sys
def load(path):
    with open(path, "rb") as f:
        return pickle.load(f)        # VULN: untrusted pickle
if __name__ == "__main__":
    load(sys.argv[1])
