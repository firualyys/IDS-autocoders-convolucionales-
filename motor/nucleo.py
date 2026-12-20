"""
Motor del IDS (entorno local): preprocesamiento, detección con el autoencoder convolucional (CAE)
y explicación de cada alerta mediante el error de reconstrucción por atributo.

Reproduce exactamente el pipeline del cuaderno 01_preparacion_datos_EdgeIIoTset:
  columnas eliminadas -> codificación (hex / categorías) -> 23 atributos ordenados ->
  Min-Max (ajustado con benigno de entrenamiento) -> matriz 5x5 -> CAE -> E -> E > tau.
"""
from __future__ import annotations

import json
import os
import threading
import time
from dataclasses import dataclass

import numpy as np
import pandas as pd

# Columnas de identificación o texto libre que el cuaderno descarta al cargar el CSV
COLS_ELIMINAR = [
    "frame.time", "ip.src_host", "ip.dst_host", "arp.src.proto_ipv4", "arp.dst.proto_ipv4",
    "http.file_data", "http.request.full_uri", "http.request.uri.query", "icmp.transmit_timestamp",
    "tcp.options", "tcp.payload", "tcp.srcport", "tcp.dstport", "udp.port",
    "mqtt.msg", "dns.qry.name",
]
COL_BIN, COL_TIPO = "Attack_label", "Attack_type"

# ---------------------------------------------------------------------------
# 1. Codificador: reglas para convertir cada columna cruda en un número
# ---------------------------------------------------------------------------

def _canon(v) -> str:
    """Representación única de un valor ('0', '0.0' y 0 -> '0'), igual que en el cuaderno."""
    s = str(v).strip()
    try:
        return f"{float(s):g}"
    except ValueError:
        return s


def construir_codificador(ruta_csv: str, columnas: list[str], chunksize: int = 300_000) -> dict:
    """Recorre el CSV original y guarda, para cada atributo conservado, cómo se convierte a número.

    Replica la función a_numerico() del cuaderno: columnas numéricas se dejan igual, columnas
    hexadecimales se pasan a entero y columnas mixtas/categóricas se codifican con el mismo
    orden de categorías (orden alfabético de pandas) que se usó al entrenar.
    """
    partes = []
    for b in pd.read_csv(ruta_csv, low_memory=False, chunksize=chunksize,
                         usecols=lambda c: c.strip() in columnas):
        b.columns = b.columns.str.strip()
        partes.append(b)
    df = pd.concat(partes, ignore_index=True)
    reglas = {}
    for c in columnas:
        serie = df[c]
        if pd.api.types.is_numeric_dtype(serie):
            reglas[c] = {"tipo": "numerico"}
            continue
        s = serie.astype(str).str.strip()
        if s.str.match(r"^0x[0-9a-fA-F]+$").mean() > 0.5:
            reglas[c] = {"tipo": "hex"}
            continue
        num = pd.to_numeric(s, errors="coerce")
        if num.notna().all():
            reglas[c] = {"tipo": "numerico"}
            continue
        canon = s.where(num.isna(), num.map(lambda v: f"{v:g}"))
        categorias = list(canon.astype("category").cat.categories)
        reglas[c] = {"tipo": "categoria", "categorias": {str(k): i for i, k in enumerate(categorias)}}
    return {"version": 1, "reglas": reglas}


def _entero(v):
    """'0x18' -> 24, '24' / '24.0' -> 24; otro texto -> None."""
    s = str(v).strip()
    try:
        return int(s, 16) if s.lower().startswith("0x") else (int(float(s)) if float(s).is_integer() else None)
    except ValueError:
        return None


def _a_numero(col: pd.Series) -> pd.Series:
    """Numérico tolerante: acepta también hexadecimales ('0x0018'), como los que escribe tshark."""
    num = pd.to_numeric(col, errors="coerce")
    if col.dtype == object:
        hexa = col.astype(str).str.strip().str.lower().str.startswith("0x")
        if hexa.any():
            num[hexa] = col[hexa].map(lambda v: int(str(v).strip(), 16))
    return num


def aplicar_codificador(df: pd.DataFrame, codificador: dict, columnas: list[str]) -> pd.DataFrame:
    out = {}
    for c in columnas:
        regla = codificador["reglas"].get(c, {"tipo": "numerico"})
        if c not in df.columns:
            out[c] = np.zeros(len(df), "float32")
            continue
        col = df[c]
        if regla["tipo"] == "categoria":
            mapa = regla["categorias"]
            desconocido = float(len(mapa))  # valor nunca visto: queda fuera del rango normal
            # mismo valor escrito distinto (p. ej. '0x00000030' frente a '0x30' de otra versión de tshark)
            por_entero = {}
            for k, i in mapa.items():
                e = _entero(k)
                if e is not None:
                    por_entero.setdefault(e, i)
            def codigo(v):
                i = mapa.get(_canon(v))
                if i is None:
                    i = por_entero.get(_entero(v), desconocido)
                return i
            out[c] = col.map(codigo)
        else:  # "numerico" y "hex"
            out[c] = _a_numero(col)
    X = pd.DataFrame(out, index=df.index)
    return X.apply(pd.to_numeric, errors="coerce").fillna(0).astype("float32")


# ---------------------------------------------------------------------------
# 2. Base de conocimiento para el analista (Tabla 16 del informe)
# ---------------------------------------------------------------------------

PATRONES = [
    # (atributos que lo disparan, nombre, qué revisar, clases asociadas en el estudio, validado)
    ({"udp.stream"}, "Volumen anómalo UDP",
     "Identificar los orígenes del flujo UDP y aplicar limitación de tasa o bloqueo en el perímetro.",
     "DDoS_UDP", True),
    ({"icmp.checksum"}, "Mensajes ICMP anómalos",
     "Filtrar ICMP no necesario; verificar si es una inundación o un sondeo del sistema operativo.",
     "DDoS_ICMP, Fingerprinting", True),
    ({"tcp.connection.rst", "tcp.flags.ack", "tcp.flags", "tcp.connection.syn",
      "tcp.connection.synack", "tcp.connection.fin"}, "Conexiones TCP anómalas (reinicios / establecimiento)",
     "Buscar escaneos o conexiones repetidas desde un mismo origen; revisar puertos expuestos y procesos no autorizados.",
     "Port_Scanning, DDoS_TCP, Backdoor, Ransomware, Uploading", True),
    ({"tcp.len", "tcp.ack_raw", "tcp.ack", "tcp.seq", "tcp.checksum"}, "Longitud o secuencia de carga útil inusual",
     "Inspeccionar el contenido de las peticiones (registros del servidor web o WAF) e intentos de autenticación repetidos.",
     "SQL_injection, XSS, Password, Vulnerability_scanner, DDoS_HTTP, MITM", True),
    ({"arp.opcode", "arp.hw.size"}, "Posible suplantación ARP",
     "Verificar las tablas ARP y la integridad del camino de red entre los dispositivos y el broker.",
     "MITM", False),
    ({"mqtt.conack.flags", "mqtt.conflag.cleansess", "mqtt.hdrflags", "mqtt.len", "mqtt.topic"},
     "Mensajes MQTT fuera de lo habitual",
     "Revisar en el broker los clientes, temas y tamaños de mensaje; confirmar si hay publicaciones no autorizadas.",
     "—", False),
    ({"mbtcp.len"}, "Tráfico Modbus/TCP inusual",
     "Revisar las órdenes Modbus enviadas a los controladores y su origen.", "—", False),
    ({"dns.retransmit_request", "dns.qry.name.len"}, "Consultas DNS inusuales",
     "Revisar los dominios consultados por el dispositivo (posible canal encubierto).", "—", False),
]


def patron_de(atributo: str):
    for attrs, nombre, accion, clases, validado in PATRONES:
        if atributo in attrs:
            return {"patron": nombre, "accion": accion, "clases_estudio": clases, "validado": validado}
    return {"patron": "Anomalía sin patrón conocido", "accion": "Revisar el flujo completo.",
            "clases_estudio": "—", "validado": False}


def severidad(razon: float) -> str:
    """Nivel orientativo según cuántas veces el error supera al umbral (heurística del prototipo)."""
    if razon >= 1e4:
        return "Alta"
    if razon >= 10:
        return "Media"
    return "Baja"


# ---------------------------------------------------------------------------
# 3. Detector
# ---------------------------------------------------------------------------

@dataclass
class Resultado:
    tabla: pd.DataFrame          # una fila por flujo, con decisión y explicación
    contrib: np.ndarray          # (N, k) proporción del error por atributo
    valores: np.ndarray          # (N, k) valores normalizados (0-1 = rango del tráfico normal)
    crudos: pd.DataFrame         # valores numéricos antes de normalizar
    ms_por_flujo: float


class Detector:
    def __init__(self, dir_artefactos: str, tau: float | None = None):
        import joblib
        d = dir_artefactos
        buscar = lambda nombre: next((os.path.join(r, nombre) for r, _, fs in os.walk(d) if nombre in fs), None)
        with open(buscar("metadata.json"), encoding="utf-8") as f:
            meta = json.load(f)
        self.columnas = meta["columnas_ordenadas"]
        self.n = int(meta["n"])
        self.k = len(self.columnas)
        self.scaler = joblib.load(buscar("scaler.joblib"))
        ruta_cod = buscar("codificador.json")
        self.codificador = json.load(open(ruta_cod, encoding="utf-8")) if ruta_cod else {"reglas": {}}
        self.codificador_ok = ruta_cod is not None

        ruta_cfg = buscar("config.json") or buscar("resumen.json")
        self.config = json.load(open(ruta_cfg, encoding="utf-8")) if ruta_cfg else {}
        self.resumen = self.config
        if tau is None and "tau" not in self.config:
            raise ValueError("No se encontró el umbral tau (config.json); páselo explícitamente.")
        self.tau = float(tau if tau is not None else self.config["tau"])
        self.dir = d
        self.ruta_muestra = buscar("muestra_prueba.csv")

        self._lock = threading.Lock()  # el intérprete de TFLite no admite llamadas simultáneas
        self.ruta_modelo = buscar("cae.tflite") or buscar("cae.keras")
        if self.ruta_modelo is None:
            raise FileNotFoundError("No se encontró cae.tflite ni cae.keras en " + d)
        self._cargar_modelo()

    # --- modelo -----------------------------------------------------------------
    def _cargar_modelo(self):
        self.motor = None
        if self.ruta_modelo.endswith(".tflite"):
            Interp = None
            for mod in ("ai_edge_litert.interpreter", "tflite_runtime.interpreter"):
                try:
                    Interp = __import__(mod, fromlist=["Interpreter"]).Interpreter
                    break
                except ImportError:
                    pass
            if Interp is None:
                import tensorflow as tf
                Interp = tf.lite.Interpreter
            self.it = Interp(model_path=self.ruta_modelo, num_threads=4)
            self.it.allocate_tensors()
            self.ent = self.it.get_input_details()[0]["index"]
            self.sal = self.it.get_output_details()[0]["index"]
            self.motor = "TensorFlow Lite"
        else:
            from tensorflow import keras
            self.modelo = keras.models.load_model(self.ruta_modelo, compile=False)
            self.motor = "Keras"

    def reconstruir(self, M: np.ndarray, lote: int = 4096) -> np.ndarray:
        with self._lock:
            return self._reconstruir(M, lote)

    def _reconstruir(self, M: np.ndarray, lote: int) -> np.ndarray:
        if self.motor == "Keras":
            return self.modelo.predict(M, batch_size=lote, verbose=0)
        salida = []
        for i in range(0, len(M), lote):
            x = M[i:i + lote].astype("float32")
            self.it.resize_tensor_input(self.ent, x.shape)
            self.it.allocate_tensors()
            self.it.set_tensor(self.ent, x)
            self.it.invoke()
            salida.append(self.it.get_tensor(self.sal).copy())
        return np.concatenate(salida) if salida else np.zeros_like(M)

    # --- pipeline ---------------------------------------------------------------
    def preprocesar(self, df: pd.DataFrame):
        df = df.copy()
        df.columns = df.columns.str.strip()
        X = aplicar_codificador(df, self.codificador, self.columnas)
        A = self.scaler.transform(X[self.columnas]).astype("float32")
        M = np.pad(A, ((0, 0), (0, self.n * self.n - self.k))).reshape(-1, self.n, self.n, 1)
        return X, A, M

    def analizar(self, df: pd.DataFrame) -> Resultado:
        X, A, M = self.preprocesar(df)
        t0 = time.perf_counter()
        R = self.reconstruir(M)
        ms = 1000 * (time.perf_counter() - t0) / max(len(M), 1)
        e = np.square(M - R).reshape(len(M), -1)[:, :self.k]          # error por atributo (celda)
        E = e.sum(1) / self.k                                            # Ecuación 3
        contrib = e / np.maximum(e.sum(1, keepdims=True), 1e-30)
        top = np.argsort(-contrib, axis=1)[:, :3]
        alerta = E > self.tau

        filas = []
        for i in range(len(M)):
            a1 = self.columnas[top[i, 0]]
            p = patron_de(a1) if alerta[i] else {"patron": "", "accion": "", "clases_estudio": "", "validado": ""}
            razon = E[i] / self.tau
            filas.append({
                "flujo": i,
                "decision": "ALERTA" if alerta[i] else "Normal",
                "severidad": severidad(razon) if alerta[i] else "",
                "error_E": float(E[i]),
                "veces_umbral": float(razon),
                "atributo_1": a1, "aporte_1_%": round(100 * contrib[i, top[i, 0]], 1),
                "atributo_2": self.columnas[top[i, 1]], "aporte_2_%": round(100 * contrib[i, top[i, 1]], 1),
                "atributo_3": self.columnas[top[i, 2]], "aporte_3_%": round(100 * contrib[i, top[i, 2]], 1),
                "fuera_de_rango": int(((A[i] < 0) | (A[i] > 1)).sum()),
                "patron": p["patron"], "que_revisar": p["accion"], "patron_validado": p["validado"],
            })
        tabla = pd.DataFrame(filas)
        if COL_TIPO in df.columns:
            tabla.insert(1, "etiqueta_real", df[COL_TIPO].astype(str).values)
        return Resultado(tabla, contrib, A, X, ms)


def alerta_a_dict(det: "Detector", res: Resultado, i: int, contexto: dict | None = None) -> dict:
    """Una alerta con todo lo que la web necesita para la tabla y la ficha."""
    f = res.tabla.iloc[i]
    return {
        "flujo": int(f["flujo"]), "etiqueta_real": f.get("etiqueta_real"),
        "severidad": f["severidad"], "error": float(f["error_E"]), "veces_umbral": float(f["veces_umbral"]),
        "top": [[f["atributo_1"], float(f["aporte_1_%"])], [f["atributo_2"], float(f["aporte_2_%"])],
                [f["atributo_3"], float(f["aporte_3_%"])]],
        "patron": f["patron"], "que_revisar": f["que_revisar"], "patron_validado": bool(f["patron_validado"]),
        "fuera_de_rango": int(f["fuera_de_rango"]),
        "aporte": np.round(100 * res.contrib[i], 2).tolist(),
        "normalizado": np.round(res.valores[i].astype("float64"), 4).tolist(),
        "observado": [float(v) for v in res.crudos.iloc[i][det.columnas].values],
        "contexto": contexto,
    }


def estado(det: "Detector") -> dict:
    return {"modelo": os.path.basename(det.ruta_modelo), "motor": det.motor, "tau": det.tau, "n": det.n, "k": det.k,
            "columnas": det.columnas, "codificador": det.codificador_ok, "muestra": det.ruta_muestra is not None,
            "config": {k: v for k, v in det.config.items() if k != "metricas_referencia"},
            "metricas_referencia": det.config.get("metricas_referencia", {})}


def evaluar(tabla: pd.DataFrame) -> pd.DataFrame | None:
    """Si el CSV trae la etiqueta real (Attack_type), resume detección por clase y TFP."""
    if "etiqueta_real" not in tabla.columns:
        return None
    g = tabla.groupby("etiqueta_real")["decision"].apply(lambda s: (s == "ALERTA").mean()).rename("tasa_alerta")
    out = pd.DataFrame({"flujos": tabla.groupby("etiqueta_real").size(), "tasa_alerta": g})
    out["tasa_alerta"] = (100 * out["tasa_alerta"]).round(2)
    out = out.rename(columns={"tasa_alerta": "flujos marcados como alerta (%)"})
    out["métrica"] = np.where(out.index == "Normal", "TFP (falsas alarmas)", "Detección")
    return out.reset_index().rename(columns={"etiqueta_real": "clase"})
