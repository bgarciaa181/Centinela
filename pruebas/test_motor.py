# Tests automáticos. Se ejecutan con:  python -m pytest -v

import logging
import os

from motor import cuarentena
from motor import firmas
from motor import heuristica


def crear(ruta, texto):
    with open(ruta, "w", encoding="utf-8") as f:
        f.write(texto)


def test_hash_conocido(tmp_path):
    archivo = tmp_path / "a.txt"
    crear(archivo, "hola")
    lista = {firmas.calcular_sha256(archivo): "Prueba"}
    assert firmas.comprobar_firma(archivo, lista) == "Prueba"


def test_archivo_limpio_no_es_sospechoso(tmp_path):
    archivo = tmp_path / "index.php"
    crear(archivo, "<?php echo 'Hola mundo'; ?>")
    puntuacion, motivos = heuristica.analizar(archivo)
    assert puntuacion < 50


def test_webshell_es_sospechosa(tmp_path):
    archivo = tmp_path / "shell.php"
    crear(archivo, "<?php exit; eval(base64_decode($_POST['x'])); ?>")
    puntuacion, motivos = heuristica.analizar(archivo)
    assert puntuacion >= 50


def test_cuarentena_y_restaurar(tmp_path):
    registro = logging.getLogger("test")
    carpeta = str(tmp_path / "cuarentena")
    archivo = str(tmp_path / "malo.php")
    crear(archivo, "contenido de prueba")

    deteccion = {"amenaza": "Prueba", "motivos": ["test"]}
    identificador = cuarentena.mover_a_cuarentena(archivo, deteccion, carpeta, registro)

    assert not os.path.exists(archivo)
    assert cuarentena.restaurar(identificador, carpeta, registro)
    with open(archivo, encoding="utf-8") as f:
        assert f.read() == "contenido de prueba"
