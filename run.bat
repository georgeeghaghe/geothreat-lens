@echo off
rem GeoThreatLens - start on Windows: double-click run.bat
rem Copyright (c) 2026 George Eghaghe - MIT Licence
setlocal
cd /d "%~dp0"

set "PY=python"
where py >nul 2>nul && set "PY=py -3"
%PY% -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>nul
if errorlevel 1 (
  echo GeoThreatLens needs Python 3.10 or newer.
  echo Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  pause
  exit /b 1
)

if not exist venv\Scripts\python.exe (
  echo First run: creating a private Python environment...
  %PY% -m venv venv || goto :fail
)

echo Checking packages (one minute the first time)...
venv\Scripts\python -m pip install --quiet --disable-pip-version-check -r requirements.txt || goto :fail

if not exist .env copy .env.example .env >nul
venv\Scripts\python app.py --open
pause
exit /b 0

:fail
echo Setup failed. Read the message above, or open an issue on GitHub.
pause
exit /b 1
