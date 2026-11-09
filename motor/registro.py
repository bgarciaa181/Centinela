# Módulo de registro (logs)
# Todo lo que pasa se guarda en logs/centinela.log y también se ve por pantalla.

import logging
import os


def crear_registro(carpeta_logs):
    os.makedirs(carpeta_logs, exist_ok=True)
    ruta_log = os.path.join(carpeta_logs, "centinela.log")

    registro = logging.getLogger("centinela")
    registro.setLevel(logging.INFO)

    # Si ya tiene salidas configuradas no las duplicamos
    if registro.handlers:
        return registro

    formato = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s")

    fichero = logging.FileHandler(ruta_log, encoding="utf-8")
    fichero.setFormatter(formato)
    registro.addHandler(fichero)

    pantalla = logging.StreamHandler()
    pantalla.setFormatter(formato)
    registro.addHandler(pantalla)

    return registro
