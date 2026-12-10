@echo off
set AH_HOME=%~dp0
set AH_NO_BOT=1
"%LOCALAPPDATA%\Programs\Python\Python311\python.exe" "%~dp0dashboard.py" 8766
