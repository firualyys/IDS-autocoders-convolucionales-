"""
API local del IDS IIoT/MQTT + servidor de la web.

    uvicorn servidor.app:app --port 8000          (desde la carpeta ids_iiot_local)

Variables de entorno opcionales:
    IDS_MODELO  carpeta del paquete exportado (por defecto ./modelo)
    IDS_TAU     umbral τ manual (por defecto, el de config.json)
"""
from __future__ import annotations

import io
from contextlib import asynccontextmanager
import os
import tempfile
from pathlib import Path

import numpy as np
import pandas as pd
from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from motor.captura import EXTENSIONES, ErrorCaptura, buscar_tshark, listar_interfaces, pcap_a_dataframe, version_tshark
from motor.en_vivo import MonitorEnVivo
from motor.nucleo import Detector, alerta_a_dict, estado, evaluar

RAIZ = Path(__file__).resolve().parent.parent
DIR_MODELO = os.environ.get("IDS_MODELO", str(RAIZ / "modelo"))
TAU = float(os.environ["IDS_TAU"]) if os.environ.get("IDS_TAU") else None
MAX_ALERTAS = 5000

@asynccontextmanager
async def _ciclo_de_vida(_app):
    yield
    if _monitor:  # al cerrar el servidor (Ctrl + C) se detiene también tshark
        _monitor.detener()


app = FastAPI(title="IDS IIoT/MQTT – CAE", version="1.1", lifespan=_ciclo_de_vida,
              description="Detección no supervisada de anomalías de día cero con explicación por atributo.")
_det: Detector | None = None
_error_carga: str | None = None
_monitor: MonitorEnVivo | None = None


def detector() -> Detector:
    global _det, _error_carga
    if _det is None:
        try:
            _det = Detector(DIR_MODELO, TAU)
            _error_carga = None
        except Exception as e:  # noqa: BLE001
            _error_carga = f"{type(e).__name__}: {e}"
            raise HTTPException(503, f"No se pudo cargar el modelo desde {DIR_MODELO}. {_error_carga}")
    return _det


def _respuesta(det: Detector, df: pd.DataFrame, contexto: pd.DataFrame | None = None) -> dict:
    res = det.analizar(df)
    t = res.tabla
    alerta = (t["decision"] == "ALERTA").values
    logE = np.log10(np.maximum(t["error_E"].values, 1e-14))
    bordes = np.linspace(logE.min() - 0.2, logE.max() + 0.2, 61)
    hist = {"bordes": bordes.round(3).tolist(),
            "normal": np.histogram(logE[~alerta], bordes)[0].tolist(),
            "alerta": np.histogram(logE[alerta], bordes)[0].tolist(),
            "log_tau": float(np.log10(det.tau))}
    idx = np.where(alerta)[0]
    idx = idx[np.argsort(-t["error_E"].values[idx])][:MAX_ALERTAS]
    alertas = []
    for i in idx:
        ctx = None if contexto is None else {k: str(v) for k, v in contexto.iloc[i].items()}
        alertas.append(alerta_a_dict(det, res, int(i), ctx))
    ev = evaluar(t)
    sev = t["severidad"].value_counts()
    return {
        "resumen": {"flujos": int(len(t)), "alertas": int(alerta.sum()),
                    "porcentaje": float(100 * alerta.mean()) if len(t) else 0.0,
                    "severidad": {s: int(sev.get(s, 0)) for s in ("Alta", "Media", "Baja")},
                    "ms_por_flujo": float(res.ms_por_flujo), "alertas_enviadas": len(alertas)},
        "histograma": hist,
        "patrones": t.loc[alerta, "patron"].value_counts().to_dict(),
        "alertas": alertas,
        "evaluacion": None if ev is None else ev.to_dict(orient="records"),
    }


@app.get("/api/estado")
def api_estado():
    ts = buscar_tshark()
    captura = {"tshark": ts is not None, "version": version_tshark(ts) if ts else None}
    try:
        return {"ok": True, **estado(detector()), "captura": captura}
    except HTTPException as e:
        return {"ok": False, "error": e.detail}


@app.post("/api/analizar")
async def api_analizar(archivo: UploadFile = File(...), max_filas: int = Form(50000)):
    det = detector()
    try:
        df = pd.read_csv(io.BytesIO(await archivo.read()), low_memory=False, nrows=max_filas or None)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(400, f"No se pudo leer el CSV: {e}")
    if df.empty:
        raise HTTPException(400, "El CSV no tiene filas.")
    return _respuesta(det, df)


@app.post("/api/analizar-pcap")
async def api_analizar_pcap(archivo: UploadFile = File(...), max_filas: int = Form(50000)):
    """Analiza una captura de Wireshark (.pcap/.pcapng): tshark extrae los campos de Edge-IIoTset."""
    det = detector()
    nombre = (archivo.filename or "captura.pcap").lower()
    if not nombre.endswith(EXTENSIONES):
        raise HTTPException(400, "El archivo debe ser una captura .pcap, .pcapng o .cap")
    fd, ruta = tempfile.mkstemp(suffix=os.path.splitext(nombre)[1])
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(await archivo.read())
        try:
            datos, contexto, info = pcap_a_dataframe(ruta, det.columnas, max_paquetes=max_filas or None)
        except ErrorCaptura as e:
            raise HTTPException(400, str(e))
    finally:
        try:
            os.remove(ruta)
        except OSError:
            pass
    out = _respuesta(det, datos, contexto)
    out["captura"] = info
    return out


@app.post("/api/analizar-muestra")
def api_muestra(max_filas: int = Form(50000)):
    det = detector()
    if not det.ruta_muestra:
        raise HTTPException(404, "El paquete no incluye muestra_prueba.csv")
    return _respuesta(det, pd.read_csv(det.ruta_muestra, low_memory=False, nrows=max_filas or None))


class Flujos(BaseModel):
    flujos: list[dict]


@app.post("/api/flujos")
def api_flujos(cuerpo: Flujos):
    """Para integrar con captura en vivo: recibe flujos como JSON (mismos nombres de campos que Edge-IIoTset)."""
    det = detector()
    res = det.analizar(pd.DataFrame(cuerpo.flujos))
    cols = ["flujo", "decision", "severidad", "error_E", "atributo_1", "aporte_1_%", "patron", "que_revisar"]
    return {"tau": det.tau, "resultados": res.tabla[cols].to_dict(orient="records")}


# ----------------------------------------------------------------- monitoreo en tiempo real
def monitor() -> MonitorEnVivo:
    global _monitor
    if _monitor is None:
        _monitor = MonitorEnVivo(detector())
    return _monitor


@app.get("/api/en-vivo/interfaces")
def api_interfaces():
    """Interfaces de red disponibles para capturar con tshark."""
    try:
        return {"interfaces": listar_interfaces()}
    except ErrorCaptura as e:
        raise HTTPException(400, str(e))


@app.post("/api/en-vivo/iniciar")
def api_iniciar(interfaz: str = Form(...), filtro: str = Form("")):
    try:
        monitor().iniciar(interfaz, filtro)
    except ErrorCaptura as e:
        raise HTTPException(400, str(e))
    return monitor().estado()


@app.post("/api/en-vivo/detener")
def api_detener():
    if _monitor:
        _monitor.detener()
    return monitor().estado()


@app.get("/api/en-vivo/estado")
def api_estado_vivo(desde: int = 0):
    """Contadores, serie por segundo y alertas nuevas (id > desde)."""
    return monitor().estado(desde)


app.mount("/static", StaticFiles(directory=RAIZ / "web"), name="static")


@app.get("/")
def inicio():
    return FileResponse(RAIZ / "web" / "index.html")
