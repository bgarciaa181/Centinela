# Centinela - Motor Antivirus Profesional Modular
#
# Comandos principales:
#   python main.py escanear <carpeta> --reporte html --hilos 8
#   python main.py vigilar <carpeta>
#   python main.py cuarentena listar

import argparse
from datetime import datetime
import json
import os
import sys
import yaml

from rich.console import Console
from rich.table import Table

from motor import cuarentena, escaner, firmas
from motor.registro import crear_registro
from motor.vigilante import iniciar_monitoreo

console = Console()

def cargar_config(ruta="config.yaml"):
    if not os.path.exists(ruta):
        # Configuración por defecto si no existe el YAML
        return {"carpeta_logs": "logs", "carpeta_cuarentena": "cuarentena", "fichero_firmas": "firmas/firmas.json"}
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
    console.print(f"[bold green][+][/bold green] Reporte JSON guardado en: [bold]{ruta_salida}[/bold]")

def generar_reporte_html(detecciones, ruta_salida="reporte_escaneo.html"):
    filas = ""
    for d in detecciones:
        motivos = ", ".join(d.get("motivos", []))
        vt_info = f"<br><small style='color:red;'>{d['virustotal']}</small>" if "virustotal" in d else ""
        filas += f"<tr><td>{d['ruta']}</td><td><span class='badge'>{d.get('puntuacion', 'N/A')} pts</span></td><td>{motivos}{vt_info}</td></tr>\n"

    html_content = f"""<!DOCTYPE html>
<html lang="es">
<head>
    <meta charset="UTF-8">
    <title>Reporte Centinela Antivirus</title>
    <style>
        body {{ font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; margin: 40px; background-color: #0f172a; color: #e2e8f0; }}
        h1 {{ color: #38bdf8; border-bottom: 2px solid #38bdf8; padding-bottom: 10px; }}
        .summary {{ background: #1e293b; padding: 20px; border-radius: 8px; margin-bottom: 25px; border: 1px solid #334155; }}
        table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
        th, td {{ padding: 14px 18px; text-align: left; border-bottom: 1px solid #334155; }}
        th {{ background-color: #0f172a; color: #38bdf8; }}
        tr:hover {{ background-color: #334155; }}
        .badge {{ background-color: #ef4444; color: white; padding: 4px 10px; border-radius: 6px; font-weight: bold; }}
    </style>
</head>
<body>
    <h1>Centinela Antivirus - Informe de Análisis</h1>
    <div class="summary">
        <p><strong>Fecha:</strong> {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
        <p><strong>Amenazas Totales:</strong> {len(detecciones)}</p>
    </div>
    <table>
        <thead>
            <tr><th>Archivo Sospechoso</th><th>Nivel de Riesgo</th><th>Patrones Detección</th></tr>
        </thead>
        <tbody>
            {filas if detecciones else "<tr><td colspan='3'>Sin amenazas detectadas. Sistema seguro.</td></tr>"}
        </tbody>
    </table>
</body>
</html>"""
    with open(ruta_salida, "w", encoding="utf-8") as f:
        f.write(html_content)
    console.print(f"[bold green][+][/bold green] Reporte HTML guardado en: [bold]{ruta_salida}[/bold]")

def comando_escanear(args, config, registro):
    lista_firmas = firmas.cargar_firmas(config.get("fichero_firmas", "")) if os.path.exists(config.get("fichero_firmas", "")) else []
    
    console.print(f"\n[bold cyan]=== INICIANDO ESCANEO EN CENTINELA ===[/bold cyan]")
    console.print(f"Carpeta objetivo: [bold]{args.carpeta}[/bold] | Hilos paralelos: [bold]{args.hilos}[/bold]\n")

    detecciones = escaner.escanear_carpeta(
        args.carpeta, 
        lista_firmas, 
        config, 
        registro, 
        vt_api_key=args.virustotal, 
        num_threads=args.hilos
    )

    # Imprimir tabla estética con la librería Rich
    table = Table(title="Resultados del Análisis", show_header=True, header_style="bold magenta")
    table.add_column("Archivo", style="cyan")
    table.add_column("Puntuación", justify="right", style="red")
    table.add_column("Motivos Detección", style="yellow")

    for d in detecciones:
        table.add_row(d["ruta"], str(d.get("puntuacion", 0)), ", ".join(d.get("motivos", [])))

    if detecciones:
        console.print(table)
    else:
        console.print("[bold green]✔ El escaneo ha finalizado sin encontrar amenazas.[/bold green]\n")

    if args.cuarentena:
        for deteccion in detecciones:
            cuarentena.mover_a_cuarentena(deteccion["ruta"], deteccion, config["carpeta_cuarentena"], registro)

    if args.reporte == "json":
        generar_reporte_json(detecciones)
    elif args.reporte == "html":
        generar_reporte_html(detecciones)

    return 1 if detecciones else 0

def comando_vigilar(args, config, registro):
    lista_firmas = firmas.cargar_firmas(config.get("fichero_firmas", "")) if os.path.exists(config.get("fichero_firmas", "")) else []
    iniciar_monitoreo(args.carpeta, lista_firmas, config, registro)
    return 0

def comando_cuarentena(args, config, registro):
    carpeta = config["carpeta_cuarentena"]

    if args.accion == "listar":
        elementos = cuarentena.listar(carpeta)
        if not elementos:
            console.print("[yellow]La cuarentena está vacía.[/yellow]")
            return 0
        
        table = Table(title="Archivos en Cuarentena")
        table.add_column("ID", style="bold")
        table.add_column("Fecha")
        table.add_column("Ruta Original")
        for item in elementos:
            table.add_row(item["id"], item["fecha"], item["ruta_original"])
        console.print(table)
        return 0

    if args.accion == "restaurar":
        if not args.id:
            console.print("[bold red]Especifica el ID a restaurar. Ejemplo: python main.py cuarentena restaurar abc123[/bold red]")
            return 2
        if cuarentena.restaurar(args.id, carpeta, registro):
            console.print(f"[bold green]Archivo {args.id} restaurado con éxito.[/bold green]")
            return 0
        return 2

def main():
    parser = argparse.ArgumentParser(description="Centinela - Antivirus modular profesional")
    sub = parser.add_subparsers(dest="comando", required=True)

    # Escanear
    p_escanear = sub.add_parser("escanear", help="Escanea una carpeta")
    p_escanear.add_argument("carpeta")
    p_escanear.add_argument("--cuarentena", action="store_true", help="Mueve las amenazas a cuarentena")
    p_escanear.add_argument("--reporte", choices=["json", "html"], help="Genera reporte en JSON o HTML")
    p_escanear.add_argument("--hilos", type=int, default=4, help="Número de hilos en paralelo (por defecto: 4)")
    p_escanear.add_argument("--virustotal", type=str, default=None, help="API Key de VirusTotal")

    # Vigilar (Monitoreo en vivo)
    p_vigilar = sub.add_parser("vigilar", help="Monitorea una carpeta en tiempo real")
    p_vigilar.add_argument("carpeta")

    # Cuarentena
    p_cuar = sub.add_parser("cuarentena", help="Gestiona la cuarentena")
    p_cuar.add_argument("accion", choices=["listar", "restaurar"])
    p_cuar.add_argument("id", nargs="?")

    args = parser.parse_args()
    config = cargar_config()
    registro = crear_registro(config.get("carpeta_logs", "logs"))

    if args.comando == "escanear":
        return comando_escanear(args, config, registro)
    elif args.comando == "vigilar":
        return comando_vigilar(args, config, registro)
    elif args.comando == "cuarentena":
        return comando_cuarentena(args, config, registro)

if __name__ == "__main__":
    sys.exit(main())