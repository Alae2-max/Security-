@echo off
cd /d "%~dp0"
python -m pip install pyinstaller
python -m PyInstaller --onefile --name WiFiAnalyzer --add-data "index.html;." app.py
pause
