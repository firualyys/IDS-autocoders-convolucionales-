# Centinela IIoT · Despliegue local del IDS (versión 1)

Este es el producto para el usuario final de la tesis *Detección de anomalías de día cero en redes IIoT bajo MQTT mediante autoencoders convolucionales*. El modelo entrenado en Colab corre en tu equipo con TensorFlow Lite, detrás de una API local, y lo usa una web para el analista de seguridad.

## Flujo de trabajo

```
Colab (cuaderno 01_…_5.ipynb)            Entorno local (esta carpeta)                     Usuario final
─────────────────────────────            ─────────────────────────────                    ─────────────
Secciones 1–10: datos, CAE,       ──►    modelo/  ← paquete_despliegue.zip
evaluación (tesis)                       motor/   preprocesa, detecta y explica   ──►    Web "Centinela IIoT"
Sección 11: exporta y verifica           servidor/ API REST (FastAPI)                     (navegador)
paquete_despliegue.zip                   web/     interfaz del analista
```

## Paso 1. Completar el cuaderno en Colab
1. Abre `01_preparacion_datos_EdgeIIoTset_5.ipynb`. Es tu cuaderno con una **sección 11** añadida al final.
2. Ejecuta las secciones 1 a 10 como siempre, y después la 11:
   - **11.2** genera `codificador.json`: conserva las categorías de `mqtt.topic`, `mqtt.conack.flags`, etc.
   - **11.3** genera `muestra_prueba.csv`: tráfico benigno de prueba que el modelo no vio, más ataques de cada clase.
   - **11.4** exporta `cae.tflite`, `cae.keras`, `scaler.joblib`, `metadata.json` y `config.json` (con τ y las versiones de las librerías).
   - **11.5** verifica: Keras y TFLite deben coincidir, y las métricas calculadas desde datos crudos deben parecerse a las de la tesis.
   - **11.6** descarga `paquete_despliegue.zip`.

## Paso 2. Integrar el modelo en tu equipo (Windows)
1. Instala Python 3.11 o 3.12.
2. Descomprime `paquete_despliegue.zip` dentro de `modelo/`.
3. Abre una terminal en esta carpeta y crea el entorno:
```bash
py -3.11 -m venv .venv
```
```bash
.venv\Scripts\activate
```
```bash
pip install -r requirements.txt
```
4. Usa la **misma versión de scikit-learn que Colab**. La encuentras en `modelo/config.json`, en `versiones.scikit_learn`. Por ejemplo:
```bash
pip install scikit-learn==1.6.1
```
5. Verifica la integración:
```bash
python scripts\verificar_modelo.py
```
El script revisa los archivos y las versiones, calcula la TFP y la detección sobre `muestra_prueba.csv` frente a la referencia de la tesis, y mide la latencia flujo a flujo.

## Paso 3. Abrir la web
Haz doble clic en `iniciar.bat`, o ejecuta:
```bash
uvicorn servidor.app:app --host 127.0.0.1 --port 8000
```
Luego abre http://127.0.0.1:8000.

### Qué hace la web
- **Analizar tráfico:**
  - Arrastras un CSV en formato Edge-IIoTset, o usas la muestra de prueba.
  - Ves indicadores, la distribución del error con el umbral τ y las alertas agrupadas por causa probable.
  - La tabla de alertas tiene búsqueda, filtros por severidad y patrón, paginación y exportación a CSV.
- **Detalle de alerta (panel lateral):**
  - Decisión, error y número de veces que supera τ.
  - Top-3 de atributos responsables y causa probable.
  - Qué revisar.
  - Mapa 5×5 con el aporte de cada atributo y valores del flujo frente al rango normal.
- **Evaluación:** si el CSV trae `Attack_type`, muestra la TFP y la detección por clase.
- **Modelo en uso:** archivo, motor, τ, versión, fecha de exportación y librerías.

## API (para integraciones futuras)
| Método | Ruta | Uso |
|---|---|---|
| GET | `/api/estado` | Estado del modelo (τ, atributos, versiones) |
| POST | `/api/analizar` | Analiza un CSV (`archivo`, `max_filas`) |
| POST | `/api/analizar-muestra` | Analiza `modelo/muestra_prueba.csv` |
| POST | `/api/flujos` | Recibe flujos en JSON (mismos nombres de campo que Edge-IIoTset). Sirve para conectar una captura en vivo |
| GET | `/docs` | Documentación interactiva generada por FastAPI |

## Estructura
| Carpeta | Contenido |
|---|---|
| `modelo/` | Paquete exportado desde Colab (no se incluye: lo genera la sección 11) |
| `motor/nucleo.py` | Preprocesamiento idéntico al del cuaderno, inferencia (TFLite o Keras), explicación y base de patrones |
| `servidor/app.py` | API REST y servidor de la web |
| `web/` | Interfaz (HTML, CSS y JavaScript sin dependencias externas: funciona sin internet) |
| `scripts/verificar_modelo.py` | Prueba de integración del modelo en el equipo |

## Limitaciones de la versión 1
- Los ataques de capa de aplicación se detectan poco (17–35 % en la tesis).
- La severidad es una heurística: *Baja* por debajo de 10·τ, *Media* entre 10·τ y 10⁴·τ, *Alta* desde 10⁴·τ.
- Los patrones para ARP, MQTT, Modbus y DNS son orientativos.
- El análisis es por lotes. Para una versión 2 quedan la captura en vivo (tshark o suscripción al broker MQTT enviando a `/api/flujos`), el historial de alertas y los usuarios.
