"""
Monitoreo en tiempo real con el motor de captura de Wireshark (tshark).

tshark captura de la tarjeta de red y escribe un paquete por línea con los campos de
Edge-IIoTset. Un hilo lee esas líneas y otro, cada segundo, pasa el lote acumulado por el
Detector (CAE en TensorFlow Lite) y guarda las alertas para la web.

    tarjeta de red -> tshark -> lote de paquetes (1 s) -> Detector -> alertas -> web
"""
from __future__ import annotations

import collections
import io
import csv
import os
import re
import subprocess
import threading
import time

import numpy as np
import pandas as pd

from motor.captura import ErrorCaptura, SIN_TSHARK, argumentos_campos, buscar_tshark, preparar_campos, tabla_a_datos
from motor.nucleo import Detector, alerta_a_dict

PERIODO_S = 1.0          # cada cuánto se analiza el lote acumulado
MAX_POR_LOTE = 50_000    # protección ante picos de tráfico (el resto se cuenta como descartado)
MAX_ALERTAS = 2000       # alertas que se conservan en memoria para la web
VENTANA_S = 120          # segundos que muestra el gráfico en vivo


class MonitorEnVivo:
    def __init__(self, det: Detector):
        self.det = det
        self._proc: subprocess.Popen | None = None
        self._hilos: list[threading.Thread] = []
        self._buffer: list[str] = []
        self._buf_lock = threading.Lock()
        self._datos_lock = threading.Lock()
        self._parar = threading.Event()
        self._reiniciar_contadores()
        self.activo = False
        self.interfaz = None
        self.filtro = ""
        self.error = None
        self.campos: list[str] = []
        self.faltantes: list[str] = []

    def _reiniciar_contadores(self):
        self.inicio = None
        self.paquetes = 0
        self.n_alertas = 0
        self.descartados = 0
        self.severidad = collections.Counter()
        self.patrones = collections.Counter()
        self.serie = collections.deque(maxlen=VENTANA_S)   # (hora, paquetes, alertas) por segundo
        self.alertas = collections.deque(maxlen=MAX_ALERTAS)
        self.ultimo_id = 0
        self.ms_por_paquete = 0.0
        self._stderr: collections.deque[str] = collections.deque(maxlen=20)

    # ------------------------------------------------------------------ control
    def iniciar(self, interfaz: str, filtro: str = "") -> None:
        if self.activo:
            raise ErrorCaptura("El monitoreo ya está en marcha; deténlo antes de iniciar otro.")
        tshark = buscar_tshark()
        if not tshark:
            raise ErrorCaptura(SIN_TSHARK)
        self.campos, self.faltantes = preparar_campos(tshark, self.det.columnas)
        args = [tshark, "-i", str(interfaz), "-l", *argumentos_campos(self.campos)]
        if filtro.strip():
            args += ["-f", filtro.strip()]
        extra = {"creationflags": 0x08000000} if os.name == "nt" else {}
        self._reiniciar_contadores()
        self._parar.clear()
        self.error = None
        self._proc = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE, bufsize=0, **extra)
        # si tshark falla al arrancar (permisos, interfaz o filtro inválido) termina de inmediato
        time.sleep(1.5)
        if self._proc.poll() is not None:
            err = [l.strip() for l in self._proc.stderr.read().decode("utf-8", "replace").splitlines()
                   if l.strip() and not re.search(r"packets? captured|^Capturing on|Running as user|dangerous", l)]
            self._proc = None
            raise ErrorCaptura("tshark no pudo iniciar la captura: " + ((" ".join(err[-2:])).rstrip(".") if err else "error desconocido")
                               + ". En Windows, verifica que Npcap esté instalado (viene con Wireshark).")
        self.activo, self.interfaz, self.filtro, self.inicio = True, str(interfaz), filtro.strip(), time.time()
        proc = self._proc
        self._hilos = [threading.Thread(target=self._leer, args=(proc,), daemon=True),
                       threading.Thread(target=self._leer_errores, args=(proc,), daemon=True),
                       threading.Thread(target=self._analizar_periodicamente, args=(proc,), daemon=True)]
        for h in self._hilos:
            h.start()

    def detener(self) -> None:
        self._parar.set()
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None
        self.activo = False

    # ------------------------------------------------------------------ hilos
    def _leer(self, proc):
        for linea in iter(proc.stdout.readline, b""):
            with self._buf_lock:
                self._buffer.append(linea.decode("utf-8", "replace").rstrip("\r\n"))
            if self._parar.is_set():
                break
        if not self._parar.is_set():  # tshark terminó por su cuenta
            self.error = "La captura se detuvo: " + (" ".join(list(self._stderr)[-2:]) or "tshark finalizó.")
            self.activo = False

    def _leer_errores(self, proc):
        for linea in iter(proc.stderr.readline, b""):
            texto = linea.decode("utf-8", "replace").strip()
            if texto:
                self._stderr.append(texto)

    def _analizar_periodicamente(self, proc):
        while True:
            t0 = time.time()
            terminado = self._parar.is_set() or proc.poll() is not None
            with self._buf_lock:
                lote, self._buffer = self._buffer, []
            if lote or not terminado:
                try:
                    self._procesar(lote)
                except Exception as e:  # noqa: BLE001
                    self.error = f"Error al analizar: {type(e).__name__}: {e}"
            if terminado:
                break
            self._parar.wait(max(0.0, PERIODO_S - (time.time() - t0)))

    def _procesar(self, lote: list[str]):
        hora = time.strftime("%H:%M:%S")
        if len(lote) > MAX_POR_LOTE:
            with self._datos_lock:
                self.descartados += len(lote) - MAX_POR_LOTE
            lote = lote[-MAX_POR_LOTE:]
        if not lote:
            with self._datos_lock:
                self.serie.append((hora, 0, 0))
            return
        tabla = pd.read_csv(io.StringIO("\n".join(lote)), sep="\t", dtype=str, keep_default_na=False, header=None,
                            names=self.campos, quoting=csv.QUOTE_NONE, engine="python")
        datos, ctx = tabla_a_datos(tabla, self.det.columnas)
        res = self.det.analizar(datos)
        alerta = (res.tabla["decision"] == "ALERTA").values
        nuevas = []
        for i in np.where(alerta)[0]:
            c = {k: str(v) for k, v in ctx.iloc[i].items()}
            a = alerta_a_dict(self.det, res, int(i), c)
            nuevas.append(a)
        with self._datos_lock:
            for a in nuevas:
                self.ultimo_id += 1
                a["flujo"] = self.ultimo_id
                self.alertas.append(a)
                self.severidad[a["severidad"]] += 1
                self.patrones[a["patron"]] += 1
            self.paquetes += len(datos)
            self.n_alertas += len(nuevas)
            self.ms_por_paquete = res.ms_por_flujo
            self.serie.append((hora, len(datos), len(nuevas)))

    # ------------------------------------------------------------------ consulta
    def estado(self, desde: int = 0) -> dict:
        with self._datos_lock:
            nuevas = [a for a in self.alertas if a["flujo"] > desde]
            dur = (time.time() - self.inicio) if self.inicio else 0
            return {
                "activo": self.activo, "interfaz": self.interfaz, "filtro": self.filtro, "error": self.error,
                "segundos": round(dur, 1), "paquetes": self.paquetes, "alertas": self.n_alertas,
                "porcentaje": 100 * self.n_alertas / self.paquetes if self.paquetes else 0.0,
                "paquetes_por_s": (self.serie[-1][1] / PERIODO_S) if self.serie else 0.0,
                "descartados": self.descartados, "ms_por_paquete": self.ms_por_paquete,
                "severidad": {s: self.severidad.get(s, 0) for s in ("Alta", "Media", "Baja")},
                "patrones": dict(self.patrones.most_common()),
                "serie": [{"hora": h, "paquetes": p, "alertas": a} for h, p, a in self.serie],
                "campos_no_disponibles": self.faltantes,
                "ultimo_id": self.ultimo_id,
                "nuevas": nuevas[-500:],
            }
