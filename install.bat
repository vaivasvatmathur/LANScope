@echo off
title LANScope Installer
setlocal

echo ========================================
echo          LANScope Installer
echo ========================================
echo.

echo [1/3] Checking Python...

set "PYTHON="

py -3 --version >nul 2>nul
if not errorlevel 1 (
    set "PYTHON=py -3"
) else (
    python --version >nul 2>nul
    if not errorlevel 1 (
        set "PYTHON=python"
    )
)

if not defined PYTHON (
    echo ERROR: Python 3 was not found.
    echo Install Python 3.12 or newer from:
    echo https://www.python.org/downloads/
    echo.
    pause
    exit /b 1
)

%PYTHON% --version
if errorlevel 1 (
    echo ERROR: Could not run Python.
    pause
    exit /b 1
)

if not exist ".venv\Scripts\python.exe" (
    echo.
    echo [2/3] Creating virtual environment...
    %PYTHON% -m venv .venv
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

endlocal