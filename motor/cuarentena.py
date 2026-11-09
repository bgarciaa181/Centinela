# Módulo de cuarentena
# Cifra el archivo peligroso con AES (Fernet), lo guarda en la carpeta de cuarentena
# y borra el original. Guarda los datos en indice.json para poder restaurarlo.

import json
import os
import uuid
from datetime import datetime

from cryptography.fernet import Fernet


def obtener_clave(carpeta):
    # La clave se crea la primera vez y se guarda en clave.key
    # IMPORTANTE: sin esta clave no se pueden restaurar los archivos
    os.makedirs(carpeta, exist_ok=True)
    ruta_clave = os.path.join(carpeta, "clave.key")

    if not os.path.exists(ruta_clave):
        clave = Fernet.generate_key()
        with open(ruta_clave, "wb") as f:
            f.write(clave)
        os.chmod(ruta_clave, 0o600)  # solo el dueño puede leerla (en Linux)

    with open(ruta_clave, "rb") as f:
        return f.read()


def leer_indice(carpeta):
    ruta_indice = os.path.join(carpeta, "indice.json")
    if not os.path.exists(ruta_indice):
        return []
    with open(ruta_indice, "r", encoding="utf-8") as f:
        return json.load(f)


def guardar_indice(carpeta, indice):
    ruta_indice = os.path.join(carpeta, "indice.json")
    with open(ruta_indice, "w", encoding="utf-8") as f:
        json.dump(indice, f, indent=4, ensure_ascii=False)


def mover_a_cuarentena(ruta, deteccion, carpeta, registro):
    fernet = Fernet(obtener_clave(carpeta))

    with open(ruta, "rb") as f:
        contenido = f.read()

    permisos = os.stat(ruta).st_mode
    contenido_cifrado = fernet.encrypt(contenido)

    identificador = uuid.uuid4().hex[:8]
    ruta_destino = os.path.join(carpeta, identificador + ".bin")

    with open(ruta_destino, "wb") as f:
        f.write(contenido_cifrado)

    os.remove(ruta)

    indice = leer_indice(carpeta)
    indice.append({
        "id": identificador,
        "ruta_original": os.path.abspath(ruta),
        "permisos": permisos,
        "fecha": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "amenaza": deteccion["amenaza"],
        "motivos": deteccion["motivos"],
    })
    guardar_indice(carpeta, indice)

    registro.warning("CUARENTENA " + ruta + " -> id " + identificador)
    return identificador


def listar(carpeta):
    return leer_indice(carpeta)


def restaurar(identificador, carpeta, registro):
    indice = leer_indice(carpeta)

    elemento = None
    for item in indice:
        if item["id"] == identificador:
            elemento = item

    if elemento is None:
        registro.error("No existe el id " + identificador + " en la cuarentena")
        return False

    fernet = Fernet(obtener_clave(carpeta))
    ruta_cifrada = os.path.join(carpeta, identificador + ".bin")

    with open(ruta_cifrada, "rb") as f:
        contenido = fernet.decrypt(f.read())

    ruta_original = elemento["ruta_original"]
    os.makedirs(os.path.dirname(ruta_original), exist_ok=True)

    with open(ruta_original, "wb") as f:
        f.write(contenido)
    os.chmod(ruta_original, elemento["permisos"])

    os.remove(ruta_cifrada)
    indice.remove(elemento)
    guardar_indice(carpeta, indice)

    registro.info("RESTAURADO " + ruta_original)
    return True
