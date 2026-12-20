#!/usr/bin/env bash
# Inicia Centinela IIoT en Linux/macOS (ejecutar desde la carpeta ids_iiot_local)
set -e
[ -d .venv ] || { python3 -m venv .venv; . .venv/bin/activate; pip install -r requirements.txt; }
. .venv/bin/activate
uvicorn servidor.app:app --host 127.0.0.1 --port 8000
