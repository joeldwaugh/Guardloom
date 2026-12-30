#!/usr/bin/env bash
# Build the thread-loom wheel and sdist, install the wheel in a clean venv,
# and exercise both old and new imports plus both CLIs.
set -euo pipefail

root="$(cd "$(dirname "$0")/../.." && pwd)"
PY="${PYTHON:-python3}"
results="${RESULTS_DIR:-$root/ci-results/package}"
commit="$("$root/.github/scripts/commit-sha.sh")"
mkdir -p "$results/dist"
checks="$results/checks.json"
rm -f "$checks"

record() {
  python3 "$root/.github/scripts/record-check.py" \
    --results "$checks" \
    --name "$1" \
    --status "$2" \
    --detail "${3:-}"
}

failed=0
run_check() {
  local name="$1"
  shift
  local log="$results/$(echo "$name" | tr ' /' '--').txt"
  set +e
  "$@" >"$log" 2>&1
  local status=$?
  set -e
  if [[ $status -eq 0 ]]; then
    record "$name" pass "exit 0"
    return 0
  fi
  record "$name" fail "exit $status"
  echo "package check failed: $name" >&2
  cat "$log" >&2 || true
  failed=1
  return 0
}

cd "$root"
"$PY" -m pip install -q build
run_check "build wheel and sdist" "$PY" -m build --outdir "$results/dist"

wheel="$(find "$results/dist" -name 'thread_loom-*.whl' -o -name 'thread-loom-*.whl' | head -n 1)"
sdist="$(find "$results/dist" -name 'thread_loom-*.tar.gz' -o -name 'thread-loom-*.tar.gz' | head -n 1)"
if [[ -n "$wheel" && -f "$wheel" ]]; then
  record "wheel artifact" pass "$wheel"
else
  record "wheel artifact" fail "wheel missing"
  failed=1
fi
if [[ -n "$sdist" && -f "$sdist" ]]; then
  record "sdist artifact" pass "$sdist"
else
  record "sdist artifact" fail "sdist missing"
  failed=1
fi

venv="$results/clean-venv"
rm -rf "$venv"
"$PY" -m venv "$venv"
"$venv/bin/pip" install -q --upgrade pip
if [[ -n "$wheel" && -f "$wheel" ]]; then
  run_check "install built wheel" "$venv/bin/pip" install -q "$wheel"
fi

run_check "import thread_loom" "$venv/bin/python" -c "import thread_loom, thread_loom.cli, thread_loom.lurethread.grader, thread_loom.outpace.pin, thread_loom.bypass.detector, thread_loom.pentest.manifest"
run_check "import guardloom" "$venv/bin/python" -c "import guardloom, guardloom.cli, guardloom.lurethread.grader, guardloom.outpace.pin, guardloom.bypass.detector, guardloom.pentest.manifest"
run_check "import thread_lure" "$venv/bin/python" -c "import thread_lure, thread_lure.grader"
run_check "import guardloom.sub" "$venv/bin/python" -c "import guardloom.cli"
run_check "from guardloom import sub" "$venv/bin/python" -c "from guardloom import cli"
run_check "from guardloom.sub import name" "$venv/bin/python" -c "from guardloom.cli import main"
run_check "module identity" "$venv/bin/python" -c "import guardloom.cli, thread_loom.cli, guardloom.lurethread, thread_loom.lurethread, guardloom.outpace, thread_loom.outpace, thread_lure.grader, thread_loom.lurethread.grader; assert guardloom.cli is thread_loom.cli; assert guardloom.lurethread is thread_loom.lurethread; assert guardloom.outpace is thread_loom.outpace; assert thread_lure.grader is thread_loom.lurethread.grader"
run_check "python -m guardloom" "$venv/bin/python" -m guardloom --help
run_check "python -m thread_loom" "$venv/bin/python" -m thread_loom --help
run_check "guardloom CLI" "$venv/bin/guardloom" --help
run_check "thread-loom CLI" "$venv/bin/thread-loom" --help
run_check "wheel contains all packages" "$venv/bin/python" -c "import guardloom, thread_loom, thread_lure; from pathlib import Path; assert Path(thread_loom.__file__).name=='__init__.py'; assert Path(guardloom.__file__).name=='__init__.py'; assert Path(thread_lure.__file__).name=='__init__.py'"
run_check "outpace pin paths from installed package" "$venv/bin/python" -c "from thread_loom.outpace.pin import PIN_PATH, ADMISSION_PATH; print(PIN_PATH); print(ADMISSION_PATH)"

outcome=pass
if [[ $failed -ne 0 ]]; then
  outcome=fail
fi

python3 "$root/.github/scripts/write-summary.py" \
  --suite "package" \
  --commit "$commit" \
  --outcome "$outcome" \
  --checks-json "$checks" \
  --counts-out "$results/counts.json"

if [[ "$outcome" != pass ]]; then
  exit 1
fi
echo "package checks passed"
