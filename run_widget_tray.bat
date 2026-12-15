@echo off
cd /d "%~dp0"
start "" pythonw app.py --no-browser --tray --widget
