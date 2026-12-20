"""
Verifica que el paquete exportado desde Colab funciona en este equipo.

    python scripts/verificar_modelo.py [carpeta_modelo]

Comprueba: (1) que estén todos los archivos, (2) versiones de librerías frente a las de Colab,
(3) TFP y detección sobre muestra_prueba.csv frente a la referencia de la tesis y
(4) latencia de inferencia flujo a flujo (como en el entorno periférico).
"""
import json, sys, time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))
import numpy as np, pandas as pd, sklearn

from motor.nucleo import Detector, evaluar

d = sys.argv[1] if len(sys.argv) > 1 else str(RAIZ / "modelo")
print(f"Carpeta del modelo: {d}\n")
faltan = [f for f in ["cae.tflite", "scaler.joblib", "metadata.json", "codificador.json", "config.json", "muestra_prueba.csv"]
          if not (Path(d) / f).exists()]
print("1) Archivos:", "completos" if not faltan else f"FALTAN {faltan}")
if any(f in faltan for f in ["scaler.joblib", "metadata.json", "config.json"]) or ("cae.tflite" in faltan and not (Path(d) / "cae.keras").exists()):
    sys.exit("   Descomprime paquete_despliegue.zip (sección 11 del cuaderno) en esta carpeta.")

cfg = json.load(open(Path(d) / "config.json", encoding="utf-8"))
v = cfg.get("versiones", {})
igual = sklearn.__version__ == v.get("scikit_learn", sklearn.__version__)
print(f"2) scikit-learn local {sklearn.__version__} | en Colab {v.get('scikit_learn', '?')}"
      + ("" if igual else f"  <- distinta: pip install scikit-learn=={v.get('scikit_learn')}"))

det = Detector(d)
print(f"   Motor: {det.motor} | tau = {det.tau:.4e} | {det.k} atributos")
if det.ruta_muestra:
    res = det.analizar(pd.read_csv(det.ruta_muestra, low_memory=False))
    ev = evaluar(res.tabla).set_index("clase")
    ref = cfg.get("metricas_referencia", {})
    if ref:
        ev["referencia tesis (%)"] = [ref.get("TFP_%") if c == "Normal" else
                                      round(100 * ref.get("deteccion_por_clase", {}).get(c, np.nan), 2) for c in ev.index]
    print("\n3) Resultados sobre muestra_prueba.csv (Normal = TFP; resto = detección):")
    print(ev.to_string())
    M = det.preprocesar(pd.read_csv(det.ruta_muestra, low_memory=False, nrows=1010))[2]
    t = []
    for x in M:
        t0 = time.perf_counter(); det.reconstruir(x[None]); t.append(1000 * (time.perf_counter() - t0))
    t = np.array(t[10:])
    print(f"\n4) Latencia flujo a flujo: {t.mean():.3f} ms (DE {t.std():.3f}) — meta de la tesis: <= 10 ms")
print("\nListo. Si (3) se parece a la referencia, el modelo quedó bien integrado en este equipo.")
