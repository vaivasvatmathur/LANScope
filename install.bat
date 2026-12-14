@echo off
title LANScope Installer

echo ========================================
echo          LANScope Installer
echo ========================================
echo.

where python >nul 2>nul
if errorlevel 1 (
    echo ERROR: Python was not found.
    echo Install Python from https://www.python.org/downloads/
    echo Make sure to enable Add Python to PATH.
    pause
    exit /b 1
)

echo [1/3] Checking Python...
python --version

if not exist ".venv\Scripts\python.exe" (
    echo.
    echo [2/3] Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo ERROR: Could not create virtual environment.
        pause
        exit /b 1
    )
) else (
    echo.
    echo [2/3] Existing virtual environment found.
)

echo.
echo [3/3] Installing dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 (
    echo ERROR: Could not upgrade pip.
    pause
    exit /b 1
)

".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 (
    echo ERROR: Dependency installation failed.
    pause
    exit /b 1
)

echo.
echo ========================================
echo       LANScope installation complete!
echo ========================================
echo.
echo Double-click run_lanscope.bat to start.
pause
