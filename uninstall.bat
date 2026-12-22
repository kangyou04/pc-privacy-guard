@echo off
chcp 65001 >nul
title PC Privacy Guard — Uninstall Helper
set "APP_DIR=%~dp0"
cd /d "%APP_DIR%"

echo [1/4] Stopping PC Privacy Guard processes...
taskkill /IM PCPrivacyGuard.exe /F >nul 2>&1
powershell -NoProfile -ExecutionPolicy Bypass -Command "$dir = [Environment]::GetEnvironmentVariable('APP_DIR').TrimEnd('\').ToLower(); Get-CimInstance Win32_Process | Where-Object { $_.ProcessId -ne $PID -and (($_.Name -like 'python*' -and $_.CommandLine -and $_.CommandLine.ToLower().Contains($dir)) -or ($_.Name -eq 'powershell.exe' -and $_.CommandLine -and $_.CommandLine -like '*PCPrivacyGuard_TrayIcon*')) } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }" >nul 2>&1

echo [2/4] Removing Windows startup registry entry (if registered)...
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\Run" /v "PCPrivacyGuard" /f >nul 2>&1

echo [3/4] Removing Desktop shortcut...
del /f /q "%USERPROFILE%\Desktop\PC Privacy Guard.lnk" >nul 2>&1

echo [4/4] Removing hidden Canary Decoy files (all watched folders)...
where python >nul 2>&1
if not errorlevel 1 (
    python -c "from pathlib import Path; from guard.storage import GuardStorage; from guard.security_monitors import CanaryDecoyManager; db = Path(r'%APP_DIR%data\guard_data.db'); folders = [str(Path.home() / 'Desktop'), str(Path.home() / 'Documents'), str(Path.home() / '.ssh')]; folders += [f['path'] for f in GuardStorage(db).list_watched_folders()] if db.is_file() else []; CanaryDecoyManager().remove_all(list(dict.fromkeys(folders)))" >nul 2>&1
) else (
    for %%D in ("%USERPROFILE%\Desktop" "%USERPROFILE%\Documents" "%USERPROFILE%\.ssh") do (
        attrib -h "%%~D\.pg_canary_aws_keys.env" >nul 2>&1 & del /f /q "%%~D\.pg_canary_aws_keys.env" >nul 2>&1
        attrib -h "%%~D\.pg_canary_wallet_seed.txt" >nul 2>&1 & del /f /q "%%~D\.pg_canary_wallet_seed.txt" >nul 2>&1
    )
)

echo.
echo Cleanup complete. You may now safely delete this folder.
pause
