@echo off
cd /d "%~dp0"
echo ========================================
echo AI-Powered Phishing Detector
echo ========================================
echo.
echo Current directory: %CD%
echo.
echo Checking Python installation...
python --version
if errorlevel 1 (
    echo ERROR: Python is not installed or not in PATH
    echo Please install Python from https://www.python.org/
    pause
    exit /b 1
)
echo.
echo Installing/Updating dependencies...
python -m pip install -r requirements.txt --quiet
if errorlevel 1 (
    echo ERROR: Failed to install dependencies
    pause
    exit /b 1
)
echo.
echo Starting Flask server...
echo.
echo ========================================
echo Server is starting...
echo Open your browser to: http://localhost:5000
echo Press Ctrl+C to stop the server
echo ========================================
echo.
python app.py
pause

