import json, sys
def load(path):
    with open(path) as f:
        return json.load(f)          # SAFE: json, no code execution
if __name__ == "__main__":
    load(sys.argv[1])
