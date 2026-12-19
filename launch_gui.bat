@echo off
rem DNS Tunnel Manager launcher (portable, paths relative to this file).
rem Starts without elevation (launch_gui.vbs also launches non-elevated; run as Administrator manually if you need TUN mode).
setlocal
set "HERE=%~dp0"
set "PYW="
if exist "%HERE%.venv\Scripts\pythonw.exe" set "PYW=%HERE%.venv\Scripts\pythonw.exe"
if not defined PYW (where pythonw >nul 2>nul && set "PYW=pythonw")
if not defined PYW (where pyw >nul 2>nul && set "PYW=pyw")
if not defined PYW (
  echo pythonw.exe not found. Install Python 3.8+ or create .venv in this folder.
  pause
  exit /b 1
)
cd /d "%HERE%src"
start "" "%PYW%" "%HERE%src\tunnel_gui.py"
endlocal
