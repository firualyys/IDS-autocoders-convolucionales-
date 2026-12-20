@echo off
REM Inicia Centinela IIoT en Windows (ejecutar desde la carpeta ids_iiot_local)
if not exist .venv\Scripts\activate.bat (
  echo Creando entorno virtual...
  py -3.11 -m venv .venv || python -m venv .venv
  call .venv\Scripts\activate.bat
  pip install -r requirements.txt
) else (
  call .venv\Scripts\activate.bat
)
start "" http://127.0.0.1:8000
uvicorn servidor.app:app --host 127.0.0.1 --port 8000
