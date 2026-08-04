@echo off
echo Starting Smart Audit Tool...

start "Smart Audit Backend" cmd /k "cd backend && python -m uvicorn main:app --reload --host 0.0.0.0"
timeout /t 5 >nul
start "Smart Audit Frontend" cmd /k "cd frontend && npm run dev"

echo Tool started! Open http://localhost:5173
pause
