import os
import hashlib
from concurrent.futures import ThreadPoolExecutor
import requests

def calcular_sha256(ruta_archivo):
    """Calcula el hash SHA-256 de un archivo."""
    sha256 = hashlib.sha256()
    try:
        with open(ruta_archivo, "rb") as f:
            for chunk in iter(lambda: f.read(4096), b""):
                sha256.update(chunk)
        return sha256.hexdigest()
    except Exception:
        return None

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
    from motor import heuristica

    detecciones = []
    # 1. Análisis Heurístico
    puntuacion, motivos = heuristica.analizar(ruta)
    if puntuacion >= 30:
        deteccion = {
            "ruta": ruta,
            "tipo": "heuristica",
            "puntuacion": puntuacion,
            "motivos": motivos
        }
        
        # Opcional: VirusTotal
        if vt_api_key:
            sha256 = calcular_sha256(ruta)
            positivos_vt = consultar_virustotal(sha256, vt_api_key)
            if positivos_vt is not None:
                deteccion["virustotal"] = f"{positivos_vt} detecciones en VirusTotal"
                
        detecciones.append(deteccion)
        registro.warning(f"AMENAZA [{ruta}] -> Puntos: {puntuacion} | Motivos: {', '.join(motivos)}")

    return detecciones

def escanear_carpeta(carpeta, lista_firmas, config, registro, vt_api_key=None, num_threads=4):
    """Escanea una carpeta completa utilizando múltiples hilos en paralelo."""
    archivos_a_escanean = []
    excluidos = {"venv", ".venv", ".git", "__pycache__", "node_modules", config.get("carpeta_cuarentena", "cuarentena")}

    for raiz, dirs, archivos in os.walk(carpeta):
        # Filtrar directorios ignorados sobre la marcha
        dirs[:] = [d for d in dirs if d not in excluidos]
        for archivo in archivos:
            archivos_a_escanean.append(os.path.join(raiz, archivo))

    todas_detecciones = []
    with ThreadPoolExecutor(max_workers=num_threads) as executor:
        resultados = executor.map(
            lambda ruta: analizar_archivo_individual(ruta, lista_firmas, config, registro, vt_api_key),
            archivos_a_escanean
        )
        for res in resultados:
            todas_detecciones.extend(res)

    registro.info(f"Escaneo terminado: {len(archivos_a_escanean)} archivos analizados, {len(todas_detecciones)} amenazas.")
    return todas_detecciones