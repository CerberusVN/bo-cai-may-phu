@echo off
title Cai dat may phu cho Ansible
cd /d "%~dp0"

:: Tu xin quyen Administrator neu chua co
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Dang xin quyen Administrator... Hay bam "Yes" o hop thoai hien ra.
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup-ansible.ps1"

echo.
echo Bam phim bat ky de dong cua so...
pause >nul
