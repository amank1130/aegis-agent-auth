@echo off
setlocal
cd /d "%~dp0"
if errorlevel 1 goto failed
set "TCL_LIBRARY=%~dp0runtime\tcl\tcl8.6"
set "TK_LIBRARY=%~dp0runtime\tcl\tk8.6"
"%~dp0runtime\python.exe" -I "%~dp0examples\desktop_preview.py"
if not errorlevel 1 exit /b 0
:failed
echo Preview could not start. Extract the entire ZIP to a local Windows x64 folder first.
pause
exit /b 1
