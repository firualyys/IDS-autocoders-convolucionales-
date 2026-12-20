"""
Importación de capturas de Wireshark (.pcap / .pcapng) para el IDS.

Edge-IIoTset se construyó extrayendo campos de Wireshark con tshark: cada fila del CSV es un
paquete y cada columna es un campo de Wireshark (tcp.flags, mqtt.topic, udp.stream, ...).
Este módulo repite ese proceso con tshark sobre una captura propia y devuelve una tabla con
los mismos nombres de columna, lista para el Detector.

Requisito: Wireshark instalado (incluye tshark). Ruta manual con la variable IDS_TSHARK.
"""
from __future__ import annotations

import csv
import io
import os
import shutil
import subprocess
from functools import lru_cache

import pandas as pd

EXTENSIONES = (".pcap", ".pcapng", ".cap")

# Campos de contexto: no entran al modelo, pero ayudan al analista a ubicar el paquete
CONTEXTO = {
    "frame.number": "paquete",
    "frame.time_relative": "tiempo_s",
    "frame.time_epoch": "epoch",
    "ip.src": "origen",
    "ip.dst": "destino",
    "tcp.srcport": "tcp_origen",
    "tcp.dstport": "tcp_destino",
    "udp.srcport": "udp_origen",
    "udp.dstport": "udp_destino",
    "frame.protocols": "protocolos",
}

RUTAS_TIPICAS = [
    r"C:\Program Files\Wireshark\tshark.exe",
    r"C:\Program Files (x86)\Wireshark\tshark.exe",
    "/Applications/Wireshark.app/Contents/MacOS/tshark",
    "/usr/bin/tshark",
    "/usr/local/bin/tshark",
]


class ErrorCaptura(Exception):
    """Error comprensible para el usuario (se muestra en la web)."""


def buscar_tshark() -> str | None:
    """Ubica tshark: variable IDS_TSHARK, PATH del sistema o rutas típicas de instalación."""
    manual = os.environ.get("IDS_TSHARK")
    if manual and os.path.isfile(manual):
        return manual
    en_path = shutil.which("tshark")
    if en_path:
        return en_path
    return next((r for r in RUTAS_TIPICAS if os.path.isfile(r)), None)


def _ejecutar(args: list[str], timeout: int = 600) -> subprocess.CompletedProcess:
    extra = {"creationflags": 0x08000000} if os.name == "nt" else {}  # sin ventana de consola en Windows
    return subprocess.run(args, capture_output=True, timeout=timeout, **extra)


@lru_cache(maxsize=4)
def version_tshark(ruta: str) -> str:
    try:
        salida = _ejecutar([ruta, "--version"], timeout=60).stdout.decode("utf-8", "replace")
        return salida.splitlines()[0].strip().rstrip(".") if salida else "desconocida"
    except Exception:  # noqa: BLE001
        return "desconocida"


@lru_cache(maxsize=4)
def campos_disponibles(ruta: str) -> frozenset[str]:
    """Nombres de todos los campos que reconoce esta versión de tshark."""
    salida = _ejecutar([ruta, "-G", "fields"], timeout=180).stdout.decode("utf-8", "replace")
    return frozenset(l.split("\t")[2] for l in salida.splitlines() if l.count("\t") >= 2)


def _normalizar(v: str) -> str:
    """Deja cada valor como en el CSV de Edge-IIoTset: campo ausente -> 0, booleanos -> 1/0."""
    v = v.strip()
    if v == "":
        return "0"
    if v in ("True", "False"):
        return "1" if v == "True" else "0"
    return v


def preparar_campos(tshark: str, columnas: list[str]) -> tuple[list[str], list[str]]:
    """Campos a pedir a tshark (modelo + contexto) y campos del modelo que esta versión no reconoce."""
    disponibles = campos_disponibles(tshark)
    usar = [c for c in columnas if c in disponibles]
    faltantes = [c for c in columnas if c not in disponibles]
    campos = usar + [c for c in CONTEXTO if c in disponibles and c not in usar]
    return campos, faltantes


def tabla_a_datos(tabla: pd.DataFrame, columnas: list[str]) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Tabla cruda de tshark (texto) -> (datos con columnas de Edge-IIoTset, contexto legible por paquete)."""
    datos = pd.DataFrame({c: tabla[c].map(_normalizar) if c in tabla else "0" for c in columnas}, index=tabla.index)
    ctx = pd.DataFrame({CONTEXTO[c]: tabla[c] if c in tabla else "" for c in CONTEXTO}, index=tabla.index)
    ctx["protocolo"] = ctx["protocolos"].map(lambda s: s.split(":")[-1].upper() if s else "")
    ctx["puerto_origen"] = ctx["tcp_origen"].where(ctx["tcp_origen"] != "", ctx["udp_origen"])
    ctx["puerto_destino"] = ctx["tcp_destino"].where(ctx["tcp_destino"] != "", ctx["udp_destino"])
    epoch = pd.to_numeric(ctx["epoch"], errors="coerce")
    ctx["hora"] = pd.to_datetime(epoch, unit="s", utc=True).dt.tz_convert(_zona_local()).dt.strftime("%H:%M:%S.%f").str[:-3]
    ctx["hora"] = ctx["hora"].fillna("")
    ctx = ctx[["paquete", "hora", "tiempo_s", "origen", "puerto_origen", "destino", "puerto_destino", "protocolo"]]
    return datos, ctx


def _zona_local():
    import datetime
    return datetime.datetime.now().astimezone().tzinfo


def pcap_a_dataframe(ruta_pcap: str, columnas: list[str], max_paquetes: int | None = None,
                     tshark: str | None = None) -> tuple[pd.DataFrame, pd.DataFrame, dict]:
    """Extrae con tshark los campos del modelo y los de contexto de una captura guardada.

    Devuelve (datos con columnas de Edge-IIoTset, contexto por paquete, información de la extracción).
    Una fila = un paquete, igual que en Edge-IIoTset.
    """
    tshark = tshark or buscar_tshark()
    if not tshark:
        raise ErrorCaptura(SIN_TSHARK)
    campos, faltantes = preparar_campos(tshark, columnas)
    args = [tshark, "-r", ruta_pcap, *argumentos_campos(campos)]
    if max_paquetes:
        args += ["-c", str(int(max_paquetes))]
    try:
        r = _ejecutar(args)
    except subprocess.TimeoutExpired:
        raise ErrorCaptura("tshark tardó demasiado; prueba con un archivo más pequeño o baja «Máx. flujos».")
    texto = r.stdout.decode("utf-8", "replace")
    if r.returncode != 0 and not texto.strip():
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ErrorCaptura("tshark no pudo leer la captura: " + (err[-1] if err else f"código {r.returncode}"))
    tabla = pd.read_csv(io.StringIO(texto), sep="\t", dtype=str, keep_default_na=False, header=None,
                        names=campos, quoting=csv.QUOTE_NONE, engine="python")
    if tabla.empty:
        raise ErrorCaptura("La captura no contiene paquetes.")
    datos, contexto = tabla_a_datos(tabla, columnas)
    info = {"paquetes": int(len(datos)), "tshark": version_tshark(tshark),
            "campos_no_disponibles": faltantes, "recortado": bool(max_paquetes and len(datos) >= max_paquetes)}
    return datos, contexto, info


def argumentos_campos(campos: list[str]) -> list[str]:
    """Opciones de tshark para escribir un paquete por línea, campos separados por tabulador."""
    args = ["-n", "-T", "fields", "-E", "header=n", "-E", "separator=/t", "-E", "occurrence=f", "-E", "quote=n"]
    for c in campos:
        args += ["-e", c]
    return args


def listar_interfaces(tshark: str | None = None) -> list[dict]:
    """Interfaces de red en las que tshark puede capturar (tshark -D)."""
    tshark = tshark or buscar_tshark()
    if not tshark:
        raise ErrorCaptura(SIN_TSHARK)
    r = _ejecutar([tshark, "-D"], timeout=60)
    salida = r.stdout.decode("utf-8", "replace")
    if not salida.strip():
        err = r.stderr.decode("utf-8", "replace").strip().splitlines()
        raise ErrorCaptura("tshark no encontró interfaces de red. ¿Está instalado Npcap? " + (err[-1] if err else ""))
    out = []
    for linea in salida.splitlines():
        num, _, resto = linea.partition(". ")
        if not num.strip().isdigit():
            continue
        resto = resto.strip()
        nombre = resto[resto.rfind("(") + 1:-1] if resto.endswith(")") and "(" in resto else resto
        out.append({"id": num.strip(), "nombre": nombre, "dispositivo": resto})
    return out


SIN_TSHARK = ("No se encontró tshark. Instala Wireshark (incluye tshark) desde wireshark.org "
              "o indica su ruta en la variable de entorno IDS_TSHARK.")
