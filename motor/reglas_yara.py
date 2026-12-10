# Módulo de reglas YARA
# YARA permite escribir reglas que describen cómo es un malware
# (textos que contiene, patrones...). Es lo que usan los antivirus profesionales.
#
# Las reglas están en firmas/reglas.yar
# Si la librería yara-python no está instalada, este módulo no hace nada
# y el resto de Centinela sigue funcionando.

import os

try:
    import yara
    YARA_DISPONIBLE = True
except ImportError:
    YARA_DISPONIBLE = False


def cargar_reglas(fichero_reglas):
    # Devuelve las reglas compiladas, o None si no se pueden usar
    if not YARA_DISPONIBLE:
        return None
    if not os.path.exists(fichero_reglas):
        return None
    return yara.compile(filepath=fichero_reglas)


def comprobar(ruta, reglas):
    # Devuelve la lista de reglas que coinciden con el archivo (vacía si ninguna)
    if reglas is None:
        return []
    coincidencias = reglas.match(ruta, timeout=10)
    nombres = []
    for c in coincidencias:
        nombres.append(c.rule)
    return nombres
