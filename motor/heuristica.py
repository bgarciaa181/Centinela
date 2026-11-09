# Módulo de heurística
# Busca patrones sospechosos dentro de los scripts agregando ponderación por puntos.

import math
import os
import re

PATRONES = [
    (r"eval\s*\(", 30, "Usa eval()"),
    (r"base64_decode\s*\(", 20, "Decodifica base64"),
    (r"(system|shell_exec|passthru|exec|popen|proc_open)\s*\(", 30, "Ejecuta comandos del sistema"),
    (r"\$_(GET|POST|REQUEST|COOKIE)\s*\[", 10, "Lee datos que manda el usuario"),
    (r"gzinflate\s*\(|str_rot13\s*\(", 20, "Técnicas de ofuscación"),
    (r"assert\s*\(\s*\$_", 40, "assert() con datos del usuario"),
    (r"(nc|ncat|netcat)\s+-e", 40, "Posible reverse shell con netcat"),
    (r"/dev/tcp/", 40, "Posible reverse shell en bash"),
    (r"powershell.*-enc", 30, "PowerShell con comando codificado"),
    (r"IEX\s*\(|Invoke-Expression", 25, "PowerShell ejecuta código descargado"),
    (r"(stratum\+tcp|xmrig|minerd)", 50, "Referencias a minería de criptomonedas"),
]

LIMITE_ENTROPIA = 5.5
PUNTOS_ENTROPIA = 25

# Carpetas o nombres a ignorar para evitar falsos positivos
EXCLUIDOS = {"venv", ".venv", ".git", "__pycache__", "node_modules"}


def calcular_entropia(datos):
    """Calcula la entropía de Shannon (medida de aleatoriedad del archivo)."""
    if not datos:
        return 0.0

    contador = {}
    for byte in datos:
        contador[byte] = contador.get(byte, 0) + 1

    entropia = 0.0
    for veces in contador.values():
        p = veces / len(datos)
        entropia -= p * math.log2(p)

    return entropia


def analizar(ruta):
    """Devuelve (puntuacion, lista_de_motivos). Ignora entornos y el propio motor."""
    # Evitar analizar archivos de entornos virtuales o el propio módulo heurístico
    partes_ruta = os.path.normpath(ruta).split(os.sep)
    if any(ex in partes_ruta for ex in EXCLUIDOS) or ruta.endswith("heuristica.py"):
        return 0, []

    puntuacion = 0
    motivos = []

    try:
        with open(ruta, "rb") as f:
            datos = f.read()
    except (PermissionError, FileNotFoundError):
        return 0, []

    texto = datos.decode("utf-8", errors="ignore")

    for patron, puntos, descripcion in PATRONES:
        if re.search(patron, texto, re.IGNORECASE):
            puntuacion += puntos
            motivos.append(descripcion)

    entropia = calcular_entropia(datos)
    if entropia > LIMITE_ENTROPIA:
        puntuacion += PUNTOS_ENTROPIA
        motivos.append(f"Entropía alta ({round(entropia, 2)}), parece ofuscado/cifrado")

    return puntuacion, motivos