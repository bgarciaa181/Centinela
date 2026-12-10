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

def test_escaneo_completo_encuentra_firma_y_heuristica(tmp_path):
    from motor import escaner

    registro = logging.getLogger("test")
    config = {
        "tamano_maximo_mb": 20,
        "umbral_heuristica": 50,
        "extensiones_script": [".php"],
        "exclusiones": ["venv"],
        "reglas_yara": "no_existe.yar",  # sin YARA, para probar firma y heurística
    }
    crear(tmp_path / "malo.txt", "contenido con firma conocida")
    crear(tmp_path / "shell.php", "<?php exit; eval(base64_decode($_POST['x'])); ?>")
    crear(tmp_path / "index.php", "<?php echo 'Hola'; ?>")
    lista = {firmas.calcular_sha256(tmp_path / "malo.txt"): "Prueba"}

    detecciones = escaner.escanear_carpeta(str(tmp_path), lista, config, registro)

    tipos = sorted(d["tipo"] for d in detecciones)
    assert tipos == ["firma", "heuristica"]

def test_reglas_yara_detectan_webshell(tmp_path):
    import pytest
    pytest.importorskip("yara")
    from motor import reglas_yara

    archivo = tmp_path / "shell.php"
    crear(archivo, "<?php exit; eval(base64_decode($_POST['x'])); ?>")
    reglas = reglas_yara.cargar_reglas("firmas/reglas.yar")
    assert "Webshell_PHP" in reglas_yara.comprobar(str(archivo), reglas)


def test_sin_yara_no_falla(tmp_path):
    from motor import reglas_yara

    archivo = tmp_path / "index.php"
    crear(archivo, "<?php echo 'Hola'; ?>")
    assert reglas_yara.comprobar(str(archivo), None) == []
