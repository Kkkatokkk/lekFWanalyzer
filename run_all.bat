@echo off
REM Start both backend and frontend in separate windows
cd /d "%~dp0"

echo Starting backend (FastAPI + uvicorn) on http://127.0.0.1:8000
start "Backend" cmd /k ".venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --access-log --log-level info"

timeout /t 2

echo Starting frontend (Streamlit) on http://localhost:8501
start "Frontend" cmd /k ".venv\Scripts\python.exe -m streamlit run frontend/app.py"

echo.
echo Both services are starting...
echo - Backend: http://127.0.0.1:8000
echo - Frontend: http://localhost:8501
pause
