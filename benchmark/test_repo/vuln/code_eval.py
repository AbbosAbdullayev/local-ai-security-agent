import sys
expr = sys.argv[1]
result = eval(expr)                               # VULN: eval on input
print(result)
