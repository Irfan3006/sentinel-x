@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

echo ============================================================
echo   SENTINEL-X - AI Multi-Agent Network Security Platform
echo   Quick Start Launcher
echo ============================================================
echo.

if not exist ".env" (
    if exist ".env.example" (
        echo [1/4] Creating .env from .env.example...
        copy /Y ".env.example" ".env" >nul
    ) else (
        echo [ERROR] .env and .env.example not found!
        pause
        exit /b 1
    )
) else (
    echo [1/4] .env configuration found.
)

if not exist "backend\.venv\Scripts\uvicorn.exe" (
    echo [ERROR] Python virtual environment not found at backend\.venv
    echo Please create it and install dependencies first:
    echo   cd backend ^&^& python -m venv .venv ^&^& .venv\Scripts\pip install -r requirements.txt
    pause
    exit /b 1
)

if not exist "frontend\node_modules" (
    echo [2/4] Installing frontend dependencies...
    pushd frontend
    call npm install
    if errorlevel 1 (
        popd
        echo [ERROR] npm install failed.
        pause
        exit /b 1
    )
    popd
) else (
    echo [2/4] Frontend node_modules ready.
)

echo [3/4] Starting Backend API (http://127.0.0.1:8000)...
pushd "%~dp0backend"
start "SENTINEL-X Backend (API :8000)" cmd /k ".venv\Scripts\uvicorn.exe app.main:app --host 127.0.0.1 --port 8000 --reload"
popd

echo [4/4] Starting Frontend SOC Dashboard (http://localhost:5173)...
pushd "%~dp0frontend"
start "SENTINEL-X Frontend (UI :5173)" cmd /k "npm run dev"
popd

echo.
echo Waiting for services to initialize...
timeout /t 4 /nobreak >nul

start "" "http://localhost:5173"

echo.
echo ============================================================
echo   SENTINEL-X is running!
echo   - SOC Dashboard : http://localhost:5173
echo   - Swagger Docs  : http://127.0.0.1:8000/docs
echo   - Stop Servers  : Run stop_sentinel_x.bat or close windows
echo ============================================================
echo.
pause
