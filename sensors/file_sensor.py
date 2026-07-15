"""
Sensor de Archivos - EDR Agent
Monitorea en tiempo real (vía watchdog) la creación y modificación de archivos
en carpetas sensibles, y evalúa cada evento contra el motor de reglas.
"""
import sys
import os
import time
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# Permite importar rules_engine.py y alerts.py desde la carpeta raíz del proyecto
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rules_engine import evaluar_archivo
from alerts import emitir_alerta

# Carpetas a observar y si cada una es una carpeta de inicio automático (persistencia)
CARPETAS_MONITOREADAS = {
    os.path.expandvars(r"%USERPROFILE%\Downloads"): False,
    os.path.expandvars(r"%TEMP%"): False,
    os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"): True,
}


class ManejadorArchivos(FileSystemEventHandler):

    def __init__(self, carpeta, es_carpeta_inicio, cola=None):
        self.carpeta = carpeta
        self.es_carpeta_inicio = es_carpeta_inicio
        self.cola = cola

    def _procesar_evento(self, event, tipo_evento):
        if event.is_directory:
            return

        if self.cola is not None:
            self.cola.put({
                "tipo": "archivo",
                "ruta_archivo": event.src_path,
                "tipo_evento": tipo_evento,
                "es_carpeta_inicio": self.es_carpeta_inicio,
            })
            return

        print(f"[*] Archivo {tipo_evento}: {event.src_path}")

        alertas = evaluar_archivo(event.src_path, tipo_evento, self.es_carpeta_inicio)
        for alerta in alertas:
            emitir_alerta(alerta, "(sensor de archivos)", "-", event.src_path)

    def on_created(self, event):
        self._procesar_evento(event, "creado")

    def on_modified(self, event):
        self._procesar_evento(event, "modificado")


def monitorear_archivos(cola=None):
    if cola is None:
        print("[*] Sensor de archivos iniciado. Escuchando cambios en carpetas sensibles...")
        print("[*] Presiona Ctrl+C para detener.\n")

    observer = Observer()
    for carpeta, es_carpeta_inicio in CARPETAS_MONITOREADAS.items():
        if not os.path.isdir(carpeta):
            print(f"[!] Carpeta no encontrada, se omite: {carpeta}")
            continue
        observer.schedule(ManejadorArchivos(carpeta, es_carpeta_inicio, cola), carpeta, recursive=False)
        print(f"[*] Observando: {carpeta} (carpeta de inicio: {es_carpeta_inicio})")

    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Deteniendo sensor de archivos.")
        observer.stop()
    observer.join()


if __name__ == "__main__":
    monitorear_archivos()
