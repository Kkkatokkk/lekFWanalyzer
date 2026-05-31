@echo off
REM Run Streamlit frontend from virtual environment
cd /d "%~dp0"
.venv\Scripts\python.exe -m streamlit run frontend/app.py
pause
