@echo off
REM RaceLogic GUI launcher for Windows.
setlocal
cd /d "%~dp0"

if not exist ".venv\" (
    echo [setup] Creating virtual environment...
    py -3 -m venv .venv || python -m venv .venv
)

call .venv\Scripts\activate.bat

echo [setup] Installing dependencies...
python -m pip install --quiet --upgrade pip
python -m pip install --quiet -r requirements.txt

echo [run] Starting RaceLogic GUI...
python run.py %*
