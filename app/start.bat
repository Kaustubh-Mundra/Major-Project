@echo off
rem Starts PatchGuard. The virtual environment is made before anything is installed.
rem   start.bat            newest phase
rem   start.bat --phase 1  phase 1 demo only
cd /d "%~dp0"
if not exist ".venv\Scripts\python.exe" (
  echo Creating the virtual environment...
  py -3 -m venv .venv 2>nul || python -m venv .venv
)
if not exist ".venv\Scripts\python.exe" (
  echo Python 3.11 or newer is needed. Get it from https://www.python.org/downloads/
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -c "import sys; sys.exit(sys.version_info < (3, 11))"
if errorlevel 1 (
  echo This computer's Python is older than 3.11. Install a newer one, delete the .venv folder, and start again.
  pause
  exit /b 1
)
if not exist ".venv\installed.txt" (
  echo Installing packages into the virtual environment. This happens once...
  ".venv\Scripts\python.exe" -m pip install -r requirements.txt || (pause & exit /b 1)
  echo done> ".venv\installed.txt"
)
echo PatchGuard is starting. Keep this window open. Press Ctrl+C to stop.
".venv\Scripts\python.exe" run.py %*
pause
