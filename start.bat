@echo off
setlocal
cd /d "%~dp0"
if exist "%WINDIR%\pyw.exe" (
  start "" "%WINDIR%\pyw.exe" -3 "%~dp0app.py" --open
  exit /b 0
)
start "" pythonw.exe "%~dp0app.py" --open
exit /b 0