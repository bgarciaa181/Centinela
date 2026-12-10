import os
from concurrent.futures import ThreadPoolExecutor

import requests

from motor import firmas
from motor import heuristica
from motor import reglas_yara

# Las reglas YARA se cargan una sola vez y se guardan aquí
_reglas_cargadas = {}


def obtener_reglas(config):
    fichero = config.get("reglas_yara", "firmas/reglas.yar")
    if fichero not in _reglas_cargadas:
        _reglas_cargadas[fichero] = reglas_yara.cargar_reglas(fichero)
    return _reglas_cargadas[fichero]


def consultar_virustotal(sha256, api_key):
    """Consulta el hash del archivo en la API pública de VirusTotal."""
    if not api_key:
        return None
    url = f"https://www.virustotal.com/api/v3/files/{sha256}"
    headers = {"x-apikey": api_key}
    try:
        response = requests.get(url, headers=headers, timeout=5)
        if response.status_code == 200:
            stats = response.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
            return stats.get("malicious", 0)
    except Exception:
        pass
    return None


def analizar_archivo_individual(ruta, lista_firmas, config, registro, vt_api_key=None):
    """Analiza un archivo. Devuelve una lista con la detección, o vacía si está limpio."""
    try:
        # Archivos demasiado grandes no se analizan
        tamano_maximo = config["tamano_maximo_mb"] * 1024 * 1024
        if os.path.getsize(ruta) > tamano_maximo:
            return []

        # 1. Firmas (hash conocido)
        sha256 = firmas.calcular_sha256(ruta)
        if sha256 in lista_firmas:
            deteccion = {
                "ruta": ruta,
                "tipo": "firma",
                "amenaza": lista_firmas[sha256],
                "puntuacion": 100,
                "motivos": ["Hash coincide con " + lista_firmas[sha256]],
            }
            registro.warning(f"AMENAZA [{ruta}] -> Firma: {lista_firmas[sha256]}")
            return [deteccion]

        # 2. Reglas YARA (si la librería está instalada)
        coincidencias = reglas_yara.comprobar(ruta, obtener_reglas(config))
        if coincidencias:
            deteccion = {
                "ruta": ruta,
                "tipo": "yara",
                "amenaza": coincidencias[0],
                "puntuacion": 100,
                "motivos": ["Regla YARA: " + ", ".join(coincidencias)],
            }
            registro.warning(f"AMENAZA [{ruta}] -> YARA: {', '.join(coincidencias)}")
            return [deteccion]

        # 3. Heurística (solo en scripts)
        extension = os.path.splitext(ruta)[1].lower()
        if extension not in config["extensiones_script"]:
            return []

        puntuacion, motivos = heuristica.analizar(ruta)
        if puntuacion < config["umbral_heuristica"]:
            return []

        deteccion = {
            "ruta": ruta,
            "tipo": "heuristica",
            "amenaza": "Script sospechoso",
            "puntuacion": puntuacion,
            "motivos": motivos,
        }

        # Opcional: VirusTotal
        if vt_api_key:
            positivos_vt = consultar_virustotal(sha256, vt_api_key)
            if positivos_vt is not None:
                deteccion["virustotal"] = f"{positivos_vt} detecciones en VirusTotal"

        registro.warning(f"AMENAZA [{ruta}] -> Puntos: {puntuacion} | Motivos: {', '.join(motivos)}")
        return [deteccion]

    except (PermissionError, OSError) as error:
        registro.warning(f"No se pudo leer {ruta}: {error}")
        return []


def escanear_carpeta(carpeta, lista_firmas, config, registro, vt_api_key=None, num_threads=4):
    """Escanea una carpeta completa utilizando múltiples hilos en paralelo."""
    archivos_a_escanear = []
    excluidos = config["exclusiones"]

    for raiz, dirs, archivos in os.walk(carpeta):
        # Filtrar directorios ignorados sobre la marcha
        dirs[:] = [d for d in dirs if d not in excluidos]
        for archivo in archivos:
            archivos_a_escanear.append(os.path.join(raiz, archivo))

    todas_detecciones = []
    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        resultados = executor.map(
            lambda ruta: analizar_archivo_individual(ruta, lista_firmas, config, registro, vt_api_key),
            archivos_a_escanear
        )
        for res in resultados:
            todas_detecciones.extend(res)

    registro.info(f"Escaneo terminado: {len(archivos_a_escanear)} archivos analizados, {len(todas_detecciones)} amenazas.")
    return todas_detecciones