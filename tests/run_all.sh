#!/usr/bin/env bash
# Whole suite. ~1-2 minutes (Task 1's solver does hill-climbing with restarts).
cd "$(dirname "$0")/.." || exit 1
rc=0
for t in "python3 tests/test_repo.py" "python3 tests/test_fixed_flags.py" "python3 tests/test_snippets.py" "python3 tests/test_student_paths.py" "bash tests/test_oracle.sh"; do
  echo "=================== $t"; $t || rc=1
done
echo; [ $rc -eq 0 ] && echo "ALL SUITES PASSED" || echo "SOME SUITE FAILED"; exit $rc
