#!/bin/sh
# Starts PatchGuard. The virtual environment is made before anything is installed.
set -e
cd "$(dirname "$0")"
[ -x .venv/bin/python ] || python3 -m venv .venv
[ -f .venv/installed.txt ] || { .venv/bin/python -m pip install -r requirements.txt && echo done > .venv/installed.txt; }
exec .venv/bin/python run.py "$@"
