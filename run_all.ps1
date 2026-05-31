# Start both backend and frontend in separate processes
Set-Location $PSScriptRoot

Write-Host "Starting backend (FastAPI + uvicorn) on http://127.0.0.1:8000" -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "&{ Set-Location '$PSScriptRoot'; & .\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --access-log --log-level info }" -WindowStyle Normal

Start-Sleep -Seconds 2

Write-Host "Starting frontend (Streamlit) on http://localhost:8501" -ForegroundColor Green
Start-Process powershell -ArgumentList "-NoExit", "-Command", "&{ Set-Location '$PSScriptRoot'; & .\.venv\Scripts\python.exe -m streamlit run frontend/app.py }" -WindowStyle Normal

Write-Host "`nBoth services are starting..." -ForegroundColor Cyan
Write-Host "- Backend:  http://127.0.0.1:8000" -ForegroundColor Yellow
Write-Host "- Frontend: http://localhost:8501" -ForegroundColor Yellow
