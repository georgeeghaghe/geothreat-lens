#!/usr/bin/env bash
# GeoThreatLens∞ - start on macOS or Linux:  bash run.sh
# Copyright (c) 2026 George Eghaghe - MIT Licence
set -e
cd "$(dirname "$0")"

PY=""
for c in python3.13 python3.12 python3.11 python3.10 python3 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)' 2>/dev/null; then
    PY="$c"; break
  fi
done
if [ -z "$PY" ]; then
  echo "GeoThreatLens needs Python 3.10 or newer: https://www.python.org/downloads/"
  exit 1
fi

if [ ! -x venv/bin/python ]; then
  echo "First run: creating a private Python environment..."
  if ! "$PY" -m venv venv; then
    echo "Could not create it. On Ubuntu or Debian run:  sudo apt install python3-venv   then try again."
    exit 1
  fi
fi

# Install or update packages only when requirements.txt has changed
if [ ! -f venv/.installed ] || [ requirements.txt -nt venv/.installed ]; then
  echo "Installing packages (one minute the first time)..."
  venv/bin/python -m pip install --quiet --upgrade pip
  venv/bin/python -m pip install --quiet -r requirements.txt
  touch venv/.installed
fi

[ -f .env ] || cp .env.example .env

exec venv/bin/python app.py --open
