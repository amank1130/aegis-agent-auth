@echo off
setlocal
cd /d "%~dp0"
if errorlevel 1 goto failed
set "PYTHONPATH="
set "PYTHONHOME="
if exist ".venv\Scripts\python.exe" goto install
where py >nul 2>&1
if errorlevel 1 goto usepython
py -3.13 -m venv .venv
if not errorlevel 1 goto install
:usepython
python -c "import sys, tkinter; sys.exit(sys.version_info[:2] != (3, 13))"
if errorlevel 1 goto failed
python -m venv .venv
if errorlevel 1 goto failed
:install
".venv\Scripts\python.exe" -I -m pip --isolated install --disable-pip-version-check --no-index --find-links=wheels aegis-agent-auth==0.1.0a3
if errorlevel 1 goto failed
".venv\Scripts\python.exe" examples\desktop_preview.py
if errorlevel 1 goto failed
exit /b 0
:failed
echo Preview could not start. Use Windows x64 with Python 3.13 and Tk installed. Extract the zip before launching.
pause
exit /b 1
