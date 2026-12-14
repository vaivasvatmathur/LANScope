@echo off
title LANScope

echo ========================================
echo             LANScope
echo ========================================
echo.

if not exist ".venv\Scripts\python.exe" (
    echo ERROR: LANScope is not installed.
    echo Please run install.bat first.
    pause
    exit /b 1
)

echo Starting LANScope...
echo Your browser should open automatically.
echo.
echo To stop LANScope, press Ctrl+C in this window.
echo.

".venv\Scripts\python.exe" -m streamlit run app.py

if errorlevel 1 (
    echo.
    echo LANScope stopped with an error.
    pause
)
