# Run FastAPI backend with uvicorn from virtual environment
Set-Location $PSScriptRoot
& .\.venv\Scripts\python.exe -m uvicorn backend.main:app --host 127.0.0.1 --port 8000 --access-log --log-level info
