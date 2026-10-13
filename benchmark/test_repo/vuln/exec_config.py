import sys
code = open(sys.argv[1]).read()
exec(code)                                        # VULN: exec file contents
