@echo off
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0ft-node-win.ps1" %*
exit /b %ERRORLEVEL%
