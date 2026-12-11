@echo off
title AegisMesh Zero-Trust AI Firewall
cd /d "%~dp0"
echo Starting AegisMesh Server...
echo Your browser will open automatically at http://127.0.0.1:8080
echo Press Ctrl+C in this window to stop the server.
echo.
python app.py
if errorlevel 1 (
    echo.
    echo Failed to start AegisMesh. Make sure Python 3 is installed.
    pause
)
