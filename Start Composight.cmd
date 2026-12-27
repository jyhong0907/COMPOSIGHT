@echo off
setlocal
cd /d "%~dp0"
set "PY=%LocalAppData%\Programs\Python\Python313\python.exe"
set "ENV=.venv"
if exist "..\.composight-env\Scripts\python.exe" set "ENV=..\.composight-env"
if not exist "%ENV%\Scripts\python.exe" (
    echo Setting up the local Python environment...
    if exist "%PY%" (
        "%PY%" -m venv "%ENV%"
    ) else (
        py -3.13 -m venv "%ENV%"
    )
    if errorlevel 1 goto failed
)
"%ENV%\Scripts\python.exe" -c "import fastapi,uvicorn,httpx,reportlab,jinja2,sigstore" 2>nul
if errorlevel 1 (
    "%ENV%\Scripts\python.exe" -m pip install -r requirements.txt
    if errorlevel 1 goto failed
)
"%ENV%\Scripts\python.exe" run.py
if errorlevel 1 goto failed
exit /b 0
:failed
echo Composight could not start. Check Python 3.13 and the messages above.
pause
exit /b 1
