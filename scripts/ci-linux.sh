#!/bin/sh
# The Linux job of .github/workflows/ci.yml, runnable in a clean container:
#
#   docker run --rm -v "$PWD:/src:ro" python:3.12-slim sh /src/scripts/ci-linux.sh
#
# The checkout is mounted read-only and copied, so nothing is written back.
set -eu

mkdir /work
cd /src
tar --exclude=./.venv --exclude=./.git --exclude=./.corpus --exclude=./out \
    --exclude=./.hypothesis --exclude=./.mypy_cache --exclude=./.ruff_cache \
    --exclude=./.pytest_cache -cf - . | tar -xf - -C /work
cd /work

python -m pip install --quiet --root-user-action=ignore -e ".[dev]"
echo "== lint"
ruff check src tests scripts
ruff format --check src tests scripts
echo "== types"
mypy
echo "== fetch"
sigrob fetch
echo "== tests"
pytest -q
echo "== evaluation"
sigrob evaluate --out out --expect results | tail -n 3
echo "== all steps passed on $(python --version)"
