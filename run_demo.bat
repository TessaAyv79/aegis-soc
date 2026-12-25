@echo off
cd /d "%~dp0"
python -m aegis_soc demo
if exist aegis_state\reports\dashboard.html start "" aegis_state\reports\dashboard.html
pause
