@echo off
chcp 65001 >nul
title PC Privacy Guard — One-Click Installer & Launcher
cd /d "%~dp0"

echo ==================================================
echo   PC Privacy Guard — Windows Privacy Monitor
echo ==================================================
echo.

where python >nul 2>&1
if errorlevel 1 (
    echo [!] Python 3.10+ is required to run PC Privacy Guard.
    echo [!] Opening official Python download page...
    echo     (Make sure to check "Add python.exe to PATH" during install)
    echo.
    start "" "https://www.python.org/downloads/windows/"
    pause
    exit /b 1
)

echo [1/3] Python detected. Creating Desktop shortcut...
powershell -NoProfile -ExecutionPolicy Bypass -Command "$ws = New-Object -ComObject WScript.Shell; $sc = $ws.CreateShortcut([Environment]::GetFolderPath('Desktop') + '\PC Privacy Guard.lnk'); $sc.TargetPath = '%~dp0run_widget_tray.bat'; $sc.WorkingDirectory = '%~dp0'; $sc.IconLocation = '%~dp0assets\pc_privacy_guard.ico,0'; $sc.WindowStyle = 7; $sc.Description = 'PC Privacy Guard - Live Privacy Monitor'; $sc.Save()" >nul 2>&1

echo [2/3] Launching PC Privacy Guard (System Tray + Floating Widget)...
start "" pythonw "%~dp0app.py" --tray --widget

echo [3/3] Done! Dashboard will open at http://127.0.0.1:8765/
echo.
echo Tip: You can also launch anytime from the "PC Privacy Guard" icon on your Desktop.
timeout /t 4 >nul
