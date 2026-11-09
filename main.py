# Centinela - motor antivirus modular para servidores web
#
# Uso:
#   python main.py escanear <carpeta>                     -> Escaneo normal
#   python main.py escanear <carpeta> --cuarentena        -> Mueve amenazas a cuarentena
#   python main.py escanear <carpeta> --reporte json      -> Genera reporte en formato JSON
#   python main.py escanear <carpeta> --reporte html      -> Genera reporte interactivo HTML

import argparse
from datetime import datetime
import json
import os
import sys

import yaml

from motor import cuarentena, escaner, firmas
from motor.registro import crear_registro


def cargar_config(ruta="config.yaml"):
    with open(ruta, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def generar_reporte_json(detecciones, ruta_salida="reporte_escaneo.json"):
    data = {
        "timestamp": datetime.now().isoformat(),
        "total_amenazas": len(detecciones),
        "amenazas": detecciones
    }
    with open(ruta_salida, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4, ensure_ascii=False)
    print(f"[+] Reporte JSON guardado en: {ruta_salida}")


def generar_reporte_html(detecciones, ruta_salida="reporte_escaneo.html"):
    filas = ""
    for d in detecciones:
        motivos = ", ".join(d.get("motivos", [d.get("amenaza", "Amenaza detectada")]))
        filas += f"<tr><td>{d['ruta']}</td><td><span class='badge'>{d.get('puntuacion', 'N/A')}</span></td><td>{motivos}</td></tr>\n"

    html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Reporte de Escaneo - Centinela</title>
    <style>
        body {{ font-family: Arial, sans-serif; margin: 30px; background-color: #f4f6f9; }}
        h1 {{ color: #1a252f; }}
        .summary {{ background: #fff; padding: 15px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); margin-bottom: 20px; }}
        table {{ width: 100%; border-collapse: collapse; background: #fff; border-radius: 8px; overflow: hidden; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        th, td {{ padding: 12px 15px; text-align: left; border-bottom: 1px solid #ddd; }}
        th {{ background-color: #2c3e50; color: white; }}
        tr:hover {{ background-color: #f1f1f1; }}
        .badge {{ background-color: #e74c3c; color: white; padding: 4px 8px; border-radius: 4px; font-weight: bold; }}
    </style>
</head>
<body>
    <h1>Reporte de Escaneo Antivirus - Centinela</h1>
    <div class="summary">
        <p><strong>Fecha del análisis:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Amenazas detectadas:</strong> {len(detecciones)}</p>
    </div>
    <table>
        <thead>
            <tr>
                <th>Archivo</th>
                <th>Puntuación / Riesgo</th>
                <th>Detalles de la Amenaza</th>
            </tr>
        </thead>
        <tbody>
            {filas if detecciones else "<tr><td colspan='3'>No se encontraron amenazas. El sistema está limpio.</td></tr>"}
        </tbody>
    </table>
</body>
</html>"""

    with open(ruta_salida, "w", encoding="utf-8") as f:
        f.write(html_content)
    print(f"[+] Reporte HTML interactivo guardado en: {ruta_salida}")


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

    if args.reporte == "json":
        generar_reporte_json(detecciones)
    elif args.reporte == "html":
        generar_reporte_html(detecciones)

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
    p_escanear.add_argument("--reporte", choices=["json", "html"],
                            help="Genera un reporte del escaneo en formato json o html")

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