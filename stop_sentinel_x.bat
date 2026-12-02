@echo off
setlocal
echo Stopping SENTINEL-X Backend (port 8000) and Frontend (port 5173)...

for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":8000 " ^| findstr "LISTENING"') do (
    taskkill /PID %%a /F >nul 2>&1
)

for /f "tokens=5" %%a in ('netstat -ano ^| findstr ":5173 " ^| findstr "LISTENING"') do (
    taskkill /PID %%a /F >nul 2>&1
)

taskkill /FI "WINDOWTITLE eq SENTINEL-X Backend*" /T /F >nul 2>&1
taskkill /FI "WINDOWTITLE eq SENTINEL-X Frontend*" /T /F >nul 2>&1

echo SENTINEL-X servers stopped.
pause
