# Plan de trabajo

Aquí apuntamos qué hay que hacer, quién lo hace y cómo va.
Si terminas algo, actualiza este archivo.

## Reparto

| Persona | Parte |
|---|---|
| Beatriz | Núcleo del antivirus (firmas, heurística, YARA, cuarentena) y red del laboratorio |
| Máximo | Integridad de archivos y vigilancia en tiempo real |
| Roberto | Logs de Apache/Nginx, detección de ataques web y bloqueo de IPs |
| Jorge | Procesos y persistencia, panel web y alertas |
| Todos | Pruebas, soporte Windows, Raspberry Pi y memoria |

## Estado

| Tarea | Responsable | Estado |
|---|---|---|
| Firmas por hash | Beatriz | Hecho |
| Heurística de scripts | Beatriz | Hecho |
| Cuarentena cifrada | Beatriz | Hecho |
| Escaneo con hilos en paralelo y tabla de resultados | Máximo | Hecho |
| Consulta de hashes en VirusTotal | Máximo | Hecho |
| Red del laboratorio - fase 1 (firewall) | Beatriz | En curso |
| Red del laboratorio - fase 2 (servidor web Linux) | Beatriz | Pendiente |
| Red del laboratorio - fase 3 (servidor central) | Beatriz | Pendiente |
| Red del laboratorio - fase 4 (Kali) | Beatriz | Pendiente |
| Red del laboratorio - fase 5 (servidor web Windows) | Todos | Pendiente |
| Integridad de archivos | Máximo | Pendiente |
| Vigilancia en tiempo real | Máximo | En curso |
| Análisis de logs web | Roberto | Pendiente |
| Bloqueo de IPs | Roberto | Pendiente |
| Procesos y persistencia | Jorge | Pendiente |
| Panel web | Jorge | Pendiente |
| Alertas (Telegram) | Jorge | Pendiente |
| Reglas YARA | Beatriz | Pendiente |
| Raspberry Pi (LEDs) | Todos | Esperando respuesta del centro |

## Cómo trabajamos con git

1. Antes de empezar: "git pull"
2. Cada uno trabaja en su rama: "git checkout -b nombre-del-modulo"
3. Cuando funcione, se sube la rama y se abre un Pull Request
4. Otro compañero lo revisa antes de juntarlo con "main"
5. Nadie sube nada directamente a "main"