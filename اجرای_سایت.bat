@echo off
chcp 65001 >nul
cd /d "%~dp0"
echo Starting Shahid Hemmat website...
where py >nul 2>nul
if %errorlevel%==0 (py -3 server.py) else (python server.py)
echo.
echo Server stopped or an error occurred.
pause
