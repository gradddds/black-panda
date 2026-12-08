@echo off
title Black Panda
cd /d "%~dp0"

if not exist "main.py" (
    echo ERROR: main.py not found.
    pause
    exit /b 1
)

if exist "venv\Scripts\python.exe" (
    "venv\Scripts\python.exe" main.py %*
) else (
    python main.py %*
)

if "%~1"=="" pause
