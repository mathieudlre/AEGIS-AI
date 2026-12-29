"""Run test modules. Usage: run.py MODULE...

Exit code 0 only if at least one test ran and every test passed. A skipped test,
an expected failure or an empty module is a failure.
"""

import sys
import unittest

suite = unittest.defaultTestLoader.loadTestsFromNames(sys.argv[1:])
result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
bad = sum(map(len, (
    result.failures, result.errors, result.skipped,
    result.expectedFailures, result.unexpectedSuccesses,
)))
print(f"integration: ran={result.testsRun} not-passed={bad}")
sys.exit(0 if result.testsRun and not bad else 1)
