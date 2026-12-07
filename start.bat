@echo off
title MELAF AL SOOR - Store Server
cd /d "%~dp0"
echo Starting MELAF AL SOOR Store Server...
echo Storefront: http://127.0.0.1:8080
echo Owner Admin: http://127.0.0.1:8080/admin
start "" http://127.0.0.1:8080
python app.py
pause
