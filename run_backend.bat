@echo off
REM Run FastAPI backend with uvicorn from virtual environment
cd /d "%~dp0"
.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --access-log --log-level info
pause
