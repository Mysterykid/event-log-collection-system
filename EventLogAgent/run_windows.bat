@echo off
cd /d "%~dp0"
rem Make sure the tray icon packages are installed for the Python that will run the agent
python -c "import pystray, PIL" 2>nul || python -m pip install -r requirements.txt
where pythonw >nul 2>nul && (start "" pythonw main.py) || (python main.py)
