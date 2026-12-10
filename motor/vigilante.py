import time
import os
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler
from motor.escaner import analizar_archivo_individual

class ManiobraVigilante(FileSystemEventHandler):
    def __init__(self, lista_firmas, config, registro):
        self.lista_firmas = lista_firmas
        self.config = config
        self.registro = registro

    def esta_excluido(self, ruta):
        # Mira si alguna carpeta de la ruta está en las exclusiones del config.yaml
        partes = os.path.normpath(ruta).split(os.sep)
        for excluida in self.config.get("exclusiones", []):
            if excluida in partes:
                return True
        return False

    def on_created(self, event):
        if not event.is_directory and not self.esta_excluido(event.src_path):
            print(f"[VIGILANTE] Archivo creado detectado: {event.src_path}")
            analizar_archivo_individual(event.src_path, self.lista_firmas, self.config, self.registro)

    def on_modified(self, event):
        if not event.is_directory and not self.esta_excluido(event.src_path):
            analizar_archivo_individual(event.src_path, self.lista_firmas, self.config, self.registro)

def iniciar_monitoreo(carpeta, lista_firmas, config, registro):
    event_handler = ManiobraVigilante(lista_firmas, config, registro)
    observer = Observer()
    observer.schedule(event_handler, path=carpeta, recursive=True)
    observer.start()
    print(f"[+] Modo Centinela activo. Monitoreando en tiempo real: {carpeta}")
    print("[+] Presiona Ctrl+C para detener el monitoreo.")
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
        print("\n[-] Monitoreo detenido.")
    observer.join()