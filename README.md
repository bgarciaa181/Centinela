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
- Detecta scripts sospechosos por **heurística** (webshells, reverse shells, mineros, código ofuscado)
- Mueve las amenazas a una **cuarentena cifrada** (AES con Fernet) y permite restaurarlas
- Guarda todo en un **log** ("logs/centinela.log")

## Estructura

```
centinela/
├── main.py              # Programa principal (línea de comandos)
├── config.yaml          # Configuración
├── firmas/hashes.txt    # Base de firmas
├── motor/
│   ├── firmas.py        # Hashes
│   ├── heuristica.py    # Patrones y entropía
│   ├── escaner.py       # Recorre carpetas
│   ├── cuarentena.py    # Cifrado y restauración
│   └── registro.py      # Logs
└── pruebas/
    ├── crear_muestras.py
    └── test_motor.py
```

## Instalación

```
pip install -r requirements.txt
```

## Uso

```
python pruebas/crear_muestras.py                       # crea archivos de prueba
python main.py escanear pruebas/muestras               # solo avisa
python main.py escanear pruebas/muestras --cuarentena  # avisa y aísla
python main.py cuarentena listar
python main.py cuarentena restaurar <id>
python -m pytest -v                                    # tests
```

Ejemplo para un servidor real: "sudo python main.py escanear /var/www/html"

## Aviso

La clave de la cuarentena se guarda en "cuarentena/clave.key". Si se pierde,
los archivos en cuarentena no se pueden recuperar.

Las pruebas se hacen solo con muestras inofensivas (EICAR y scripts de prueba
desactivados) en un laboratorio aislado.
