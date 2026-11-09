# Crea archivos de prueba para comprobar que el antivirus detecta bien.
# Ninguno es peligroso:
#  - eicar.com es el archivo de prueba estándar que detectan todos los antivirus
#  - falsa_webshell.php tiene "exit;" al principio, así que no hace nada aunque se ejecute
#
# Uso: python pruebas/crear_muestras.py

import base64
import os

CARPETA = os.path.join("pruebas", "muestras")
os.makedirs(CARPETA, exist_ok=True)

# Se escribe en dos trozos para que el propio script no salte en otros antivirus
eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$" + "EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

muestras = {
    "eicar.com": eicar,
    "falsa_webshell.php": "<?php exit; // muestra de prueba del TFG\n"
                          "eval(base64_decode($_POST['cmd']));\n",
    "falso_minero.sh": "#!/bin/bash\nexit 0  # muestra de prueba\n"
                       "./xmrig -o stratum+tcp://pool.ejemplo:3333\n",
    "ofuscado.js": "var x='" + base64.b64encode(os.urandom(3000)).decode() + "';\n"
                   "eval(atob(x));\n",
    "index.php": "<?php\n$nombre = 'Bea';\necho 'Hola ' . $nombre;\n",
    "estilos.css": "body { background: white; color: black; }\n",
}

for nombre, contenido in muestras.items():
    with open(os.path.join(CARPETA, nombre), "w", encoding="utf-8") as f:
        f.write(contenido)
    print("Creado", nombre)
