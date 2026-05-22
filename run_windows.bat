@echo off
setlocal EnableDelayedExpansion
title HoneyTrap — Multi-Service Honeypot
cd /d "%~dp0"

echo.
echo   HoneyTrap - Multi-Service Honeypot
echo   Fake SSH . FTP . HTTP with attacker profiling
echo ━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
echo.

where python >nul 2>&1
if %errorLevel% neq 0 (
  echo ERROR: Python not found. Install from https://python.org
  pause & exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
  echo   Creating virtual environment...
  python -m venv .venv
)

echo   Checking dependencies...
.venv\Scripts\pip install -q --upgrade pip
.venv\Scripts\pip install -q -r requirements.txt
echo   Ready
echo.
echo   Dashboard --^>  http://127.0.0.1:5001
echo   Fake SSH  --^>  port 2222
echo   Fake FTP  --^>  port 2121
echo   Fake HTTP --^>  port 8080
echo.

start "" cmd /c "timeout /t 3 >nul && start http://127.0.0.1:5001"
.venv\Scripts\python honeytrap\app.py
pause
