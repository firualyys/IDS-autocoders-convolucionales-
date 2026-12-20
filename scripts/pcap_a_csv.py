"""
Convierte una captura de Wireshark (.pcap / .pcapng) en un CSV con las columnas de Edge-IIoTset.

    python scripts\\pcap_a_csv.py captura.pcapng                 -> captura_edge.csv
    python scripts\\pcap_a_csv.py captura.pcapng salida.csv --max 50000

El CSV resultante se puede subir a la web o abrir en Excel. Incluye los 23 atributos que usa el
modelo y columnas de contexto (paquete, tiempo, origen, destino, puertos, protocolo).
Requiere Wireshark instalado (tshark); ruta manual con la variable IDS_TSHARK.
"""
import argparse
import json
import os
import sys

RAIZ = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, RAIZ)

from motor.captura import ErrorCaptura, pcap_a_dataframe  # noqa: E402


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("pcap")
    ap.add_argument("salida", nargs="?")
    ap.add_argument("--max", type=int, default=None, help="máximo de paquetes a leer")
    ap.add_argument("--modelo", default=os.path.join(RAIZ, "modelo"), help="carpeta con metadata.json")
    a = ap.parse_args()

    ruta_meta = next((os.path.join(r, "metadata.json") for r, _, fs in os.walk(a.modelo) if "metadata.json" in fs), None)
    if not ruta_meta:
        sys.exit(f"No se encontró metadata.json en {a.modelo}")
    columnas = json.load(open(ruta_meta, encoding="utf-8"))["columnas_ordenadas"]
    salida = a.salida or os.path.splitext(a.pcap)[0] + "_edge.csv"
    try:
        datos, contexto, info = pcap_a_dataframe(a.pcap, columnas, a.max)
    except ErrorCaptura as e:
        sys.exit(str(e))
    contexto.join(datos).to_csv(salida, index=False)
    print(f"{info['paquetes']:,} paquetes · {info['tshark']}")
    if info["campos_no_disponibles"]:
        print("Campos que esta versión de tshark no reconoce (quedan en 0):", ", ".join(info["campos_no_disponibles"]))
    print("CSV guardado en:", salida)


if __name__ == "__main__":
    main()
