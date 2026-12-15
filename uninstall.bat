@echo off
chcp 65001 >nul
title PC Privacy Guard — Uninstall Helper
cd /d "%~dp0"

echo [1/3] Stopping PC Privacy Guard processes...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -like 'python*' -and ($_.CommandLine -like '*pc-privacy-guard*' -or $_.CommandLine -like '*widget.py*')) -or ($_.Name -eq 'powershell.exe' -and $_.CommandLine -like '*PCPrivacyGuard_TrayIcon*') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1

echo [2/3] Removing Windows startup registry entry (if registered)...
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "PCPrivacyGuard" /f >nul 2>&1

echo [3/4] Removing Desktop shortcut...
del /f /q "%USERPROFILE%\Desktop\PC Privacy Guard.lnk" >nul 2>&1

echo [4/4] Removing hidden Canary Decoy files (if present)...
attrib -h "%USERPROFILE%\Desktop\.pg_canary_aws_keys.env" >nul 2>&1 & del /f /q "%USERPROFILE%\Desktop\.pg_canary_aws_keys.env" >nul 2>&1
attrib -h "%USERPROFILE%\Desktop\.pg_canary_wallet_seed.txt" >nul 2>&1 & del /f /q "%USERPROFILE%\Desktop\.pg_canary_wallet_seed.txt" >nul 2>&1
attrib -h "%USERPROFILE%\Documents\.pg_canary_aws_keys.env" >nul 2>&1 & del /f /q "%USERPROFILE%\Documents\.pg_canary_aws_keys.env" >nul 2>&1
attrib -h "%USERPROFILE%\Documents\.pg_canary_wallet_seed.txt" >nul 2>&1 & del /f /q "%USERPROFILE%\Documents\.pg_canary_wallet_seed.txt" >nul 2>&1

echo.
echo Cleanup complete. You may now safely delete this folder.
pause
