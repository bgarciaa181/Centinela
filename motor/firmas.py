# Módulo de firmas
# Calcula el hash SHA256 de un archivo y lo compara con una lista de hashes conocidos.

import hashlib
import os


def calcular_sha256(ruta):
    sha = hashlib.sha256()
    with open(ruta, "rb") as f:
        # Leemos por bloques para no cargar archivos grandes enteros en memoria
        bloque = f.read(4096)
        while bloque:
            sha.update(bloque)
            bloque = f.read(4096)
    return sha.hexdigest()


def cargar_firmas(fichero_firmas):
    # Formato de cada línea:  hash;nombre_de_la_amenaza
    # Las líneas que empiezan por # son comentarios
    firmas = {}

    if not os.path.exists(fichero_firmas):
        return firmas

    with open(fichero_firmas, "r", encoding="utf-8") as f:
        for linea in f:
            linea = linea.strip()
            if linea == "" or linea.startswith("#"):
                continue
            partes = linea.split(";")
            if len(partes) == 2:
                hash_amenaza = partes[0].strip().lower()
                nombre = partes[1].strip()
                firmas[hash_amenaza] = nombre

    return firmas


def comprobar_firma(ruta, firmas):
    # Devuelve el nombre de la amenaza si el hash está en la lista, o None si no
    hash_archivo = calcular_sha256(ruta)
    if hash_archivo in firmas:
        return firmas[hash_archivo]
    return None
