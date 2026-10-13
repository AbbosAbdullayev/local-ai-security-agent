import ast, sys
expr = sys.argv[1]
result = ast.literal_eval(expr)                   # SAFE: literals only
print(result)
