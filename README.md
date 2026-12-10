# Centinela

Motor antivirus modular en Python para servidores web Linux y Windows.

Proyecto de TFG del Grado Superior ASIR
Centro Zaidín Vergeles (Granada) - Curso 2026/2027

Autores:
- Beatriz García Cogolludo
- Máximo Sánchez Fernández
- Roberto Serrano Velasco
- Jorge Pello Garzón

## Qué hace (versión actual)

- Detecta archivos por **firma** (hash SHA256 de amenazas conocidas)
- Detecta amenazas con **reglas YARA** (webshells, reverse shells, mineros, EICAR)
- Detecta scripts sospechosos por **heurística** (webshells, reverse shells, mineros, código ofuscado)
- Escanea con **varios hilos en paralelo** y muestra los resultados en una tabla
- Puede consultar los hashes en **VirusTotal** (opcional, con API key)
- **Vigila una carpeta en tiempo real** y analiza los archivos nuevos o modificados
- Genera **informes** en HTML o JSON
- Mueve las amenazas a una **cuarentena cifrada** (AES con Fernet) y permite restaurarlas
- Guarda todo en un **log** ("logs/centinela.log")

## En desarrollo

- Integridad de archivos
- Análisis de logs de Apache/Nginx y bloqueo de IPs
- Procesos y persistencia
- Panel web y alertas por Telegram
- Laboratorio con firewall, DMZ, servidores web y Kali

La planificación con fechas y responsables está en nuestro tablero de Trello.

## Estructura

```
centinela/
├── main.py              # Programa principal (línea de comandos)
├── config.yaml          # Configuración
├── firmas/hashes.txt    # Base de firmas
├── firmas/reglas.yar    # Reglas YARA
├── motor/
│   ├── firmas.py        # Hashes
│   ├── heuristica.py    # Patrones y entropía
│   ├── escaner.py       # Recorre carpetas
│   ├── cuarentena.py    # Cifrado y restauración
│   ├── reglas_yara.py   # Reglas YARA
│   ├── vigilante.py     # Vigilancia en tiempo real
│   └── registro.py      # Logs
├── docs/laboratorio.md  # Guía del laboratorio
└── pruebas/
    ├── crear_muestras.py
    └── test_motor.py
```

## Instalación

```
pip install -r requirements.txt
pip install yara-python      # opcional, para las reglas YARA
```

Si yara-python no está instalado, Centinela funciona igual pero sin las reglas YARA.

## Uso

```
python pruebas/crear_muestras.py                       # crea archivos de prueba
python main.py escanear pruebas/muestras               # solo avisa
python main.py escanear pruebas/muestras --cuarentena  # avisa y aísla
python main.py escanear pruebas/muestras --hilos 8     # usa 8 hilos
python main.py escanear pruebas/muestras --reporte html  # genera un informe
python main.py vigilar pruebas/muestras                # vigila en tiempo real
python main.py cuarentena listar
python main.py cuarentena restaurar <id>
python -m pytest -v                                    # tests
```

Ejemplo para un servidor real: "sudo python main.py escanear /var/www/html"

## Cómo trabajamos

- La planificación, las fechas y quién hace cada tarea están en nuestro tablero de Trello
- Antes de empezar a trabajar: "git pull"
- Cada uno trabaja en su rama y la junta con "main" con un Pull Request que revisa otro compañero
- Antes de subir nada hay que pasar los tests: "python -m pytest -v"

## Aviso

La clave de la cuarentena se guarda en "cuarentena/clave.key". Si se pierde,
los archivos en cuarentena no se pueden recuperar.

Las pruebas se hacen solo con muestras inofensivas (EICAR y scripts de prueba
desactivados) en un laboratorio aislado.
