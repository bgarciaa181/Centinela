# Módulo de heurística
# Busca cosas sospechosas dentro de los scripts aunque no estén en la lista de firmas.
# Cada patrón suma puntos. Si se pasa del umbral, el archivo es sospechoso.

import math
import re

# (patrón, puntos, descripción)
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

# Si la entropía pasa de este valor, el texto parece cifrado u ofuscado
LIMITE_ENTROPIA = 5.5
PUNTOS_ENTROPIA = 25


def calcular_entropia(datos):
    # Entropía de Shannon: mide lo "aleatorio" que es el contenido.
    # Texto normal: 4-5. Código ofuscado o cifrado: más de 5.5
    if len(datos) == 0:
        return 0.0

    contador = {}
    for byte in datos:
        contador[byte] = contador.get(byte, 0) + 1

    entropia = 0.0
    for veces in contador.values():
        p = veces / len(datos)
        entropia = entropia - p * math.log2(p)

    return entropia


def analizar(ruta):
    # Devuelve (puntuacion, lista_de_motivos)
    puntuacion = 0
    motivos = []

    with open(ruta, "rb") as f:
        datos = f.read()

    texto = datos.decode("utf-8", errors="ignore")

    for patron, puntos, descripcion in PATRONES:
        if re.search(patron, texto, re.IGNORECASE):
            puntuacion = puntuacion + puntos
            motivos.append(descripcion)

    entropia = calcular_entropia(datos)
    if entropia > LIMITE_ENTROPIA:
        puntuacion = puntuacion + PUNTOS_ENTROPIA
        motivos.append("Entropía alta (" + str(round(entropia, 2)) + "), parece ofuscado")

    return puntuacion, motivos
