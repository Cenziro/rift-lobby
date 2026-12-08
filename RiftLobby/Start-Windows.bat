@echo off
cd /d "%~dp0"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Start-Windows.ps1"
if errorlevel 1 (
  echo.
  echo Startup failed. Please send a screenshot of this window.
  pause
  exit /b 1
)
exit /b 0
