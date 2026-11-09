# Centinela - motor antivirus modular para servidores web
#
# Uso:
#   python main.py escanear <carpeta>              -> solo avisa
#   python main.py escanear <carpeta> --cuarentena -> avisa y mete en cuarentena
#   python main.py cuarentena listar
#   python main.py cuarentena restaurar <id>

import argparse
import sys

import yaml

from motor import cuarentena
from motor import escaner
from motor import firmas
from motor.registro import crear_registro


def cargar_config(ruta="config.yaml"):
    with open(ruta, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def comando_escanear(args, config, registro):
    lista_firmas = firmas.cargar_firmas(config["fichero_firmas"])
    registro.info("Firmas cargadas: " + str(len(lista_firmas)))
    registro.info("Escaneando " + args.carpeta)

    detecciones = escaner.escanear_carpeta(args.carpeta, lista_firmas, config, registro)

    if args.cuarentena:
        for deteccion in detecciones:
            cuarentena.mover_a_cuarentena(
                deteccion["ruta"], deteccion, config["carpeta_cuarentena"], registro
            )

    # Código de salida 1 si hay amenazas (útil para scripts y cron)
    if len(detecciones) > 0:
        return 1
    return 0


def comando_cuarentena(args, config, registro):
    carpeta = config["carpeta_cuarentena"]

    if args.accion == "listar":
        elementos = cuarentena.listar(carpeta)
        if len(elementos) == 0:
            print("La cuarentena está vacía")
        for item in elementos:
            print(item["id"] + " | " + item["fecha"] + " | "
                  + item["amenaza"] + " | " + item["ruta_original"])
        return 0

    if args.accion == "restaurar":
        if args.id is None:
            print("Falta el id. Ejemplo: python main.py cuarentena restaurar a1b2c3d4")
            return 2
        if cuarentena.restaurar(args.id, carpeta, registro):
            return 0
        return 2


def main():
    parser = argparse.ArgumentParser(description="Centinela - antivirus para servidores web")
    sub = parser.add_subparsers(dest="comando", required=True)

    p_escanear = sub.add_parser("escanear", help="Escanea una carpeta")
    p_escanear.add_argument("carpeta")
    p_escanear.add_argument("--cuarentena", action="store_true",
                            help="Mueve las amenazas a la cuarentena")

    p_cuar = sub.add_parser("cuarentena", help="Gestiona la cuarentena")
    p_cuar.add_argument("accion", choices=["listar", "restaurar"])
    p_cuar.add_argument("id", nargs="?")

    args = parser.parse_args()
    config = cargar_config()
    registro = crear_registro(config["carpeta_logs"])

    if args.comando == "escanear":
        return comando_escanear(args, config, registro)
    if args.comando == "cuarentena":
        return comando_cuarentena(args, config, registro)


if __name__ == "__main__":
    sys.exit(main())
