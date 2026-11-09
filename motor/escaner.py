# Módulo escáner
# Recorre una carpeta y pasa cada archivo por las firmas y la heurística.

import os

from motor import firmas
from motor import heuristica


def esta_excluido(ruta, exclusiones):
    partes = os.path.normpath(ruta).split(os.sep)
    for excluida in exclusiones:
        if excluida in partes:
            return True
    return False


def escanear_archivo(ruta, lista_firmas, config):
    # Devuelve un diccionario con la detección, o None si el archivo está limpio

    tamano_maximo = config["tamano_maximo_mb"] * 1024 * 1024
    if os.path.getsize(ruta) > tamano_maximo:
        return None

    # 1. Firmas (hash conocido)
    amenaza = firmas.comprobar_firma(ruta, lista_firmas)
    if amenaza is not None:
        return {
            "ruta": ruta,
            "tipo": "firma",
            "amenaza": amenaza,
            "puntuacion": 100,
            "motivos": ["Hash coincide con " + amenaza],
        }

    # 2. Heurística (solo en scripts)
    extension = os.path.splitext(ruta)[1].lower()
    if extension in config["extensiones_script"]:
        puntuacion, motivos = heuristica.analizar(ruta)
        if puntuacion >= config["umbral_heuristica"]:
            return {
                "ruta": ruta,
                "tipo": "heuristica",
                "amenaza": "Script sospechoso",
                "puntuacion": puntuacion,
                "motivos": motivos,
            }

    return None


def escanear_carpeta(carpeta, lista_firmas, config, registro):
    detecciones = []
    total = 0

    for raiz, carpetas, archivos in os.walk(carpeta):
        if esta_excluido(raiz, config["exclusiones"]):
            continue

        for nombre in archivos:
            ruta = os.path.join(raiz, nombre)
            total = total + 1
            try:
                resultado = escanear_archivo(ruta, lista_firmas, config)
            except (PermissionError, OSError) as error:
                registro.warning("No se pudo leer " + ruta + ": " + str(error))
                continue

            if resultado is not None:
                detecciones.append(resultado)
                registro.warning(
                    "AMENAZA [" + resultado["tipo"] + "] " + ruta
                    + " -> " + ", ".join(resultado["motivos"])
                )

    registro.info("Escaneo terminado: " + str(total) + " archivos, "
                  + str(len(detecciones)) + " amenazas")
    return detecciones
