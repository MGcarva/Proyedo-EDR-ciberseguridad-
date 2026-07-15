"""
Sensor de Procesos - EDR Agent
Escucha en tiempo real la creación de nuevos procesos usando WMI,
y evalúa cada uno contra el motor de reglas.
"""
import wmi
import pythoncom
import datetime
import sys
import os

# Permite importar rules_engine.py y alerts.py desde la carpeta raíz del proyecto
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rules_engine import evaluar_proceso
from alerts import emitir_alerta


def monitorear_procesos(cola=None):
    # WMI/pythoncom necesita el apartment COM inicializado en el hilo donde corre
    # (relevante cuando este sensor se ejecuta dentro de un thread desde main.py)
    pythoncom.CoInitialize()
    try:
        conexion = wmi.WMI()
        if cola is None:
            print("[*] Sensor de procesos iniciado. Escuchando creación de procesos...")
            print("[*] Presiona Ctrl+C para detener.\n")

        watcher = conexion.Win32_Process.watch_for("creation")

        while True:
            try:
                nuevo_proceso = watcher()

                nombre = nuevo_proceso.Name
                pid = nuevo_proceso.ProcessId
                linea_comando = nuevo_proceso.CommandLine
                proceso_padre_pid = nuevo_proceso.ParentProcessId
                ruta_ejecutable = getattr(nuevo_proceso, "ExecutablePath", None)

                if cola is not None:
                    cola.put({
                        "tipo": "proceso",
                        "nombre": nombre,
                        "pid": pid,
                        "linea_comando": linea_comando,
                        "padre_pid": proceso_padre_pid,
                        "ruta_ejecutable": ruta_ejecutable,
                    })
                    continue

                timestamp = datetime.datetime.now().strftime("%H:%M:%S")
                print(f"[{timestamp}] Proceso creado: {nombre} (PID: {pid})")
                print(f"    Padre PID: {proceso_padre_pid}")
                print(f"    Línea de comando: {linea_comando}")
                print("-" * 60)

                # Evaluamos el proceso contra las reglas
                alertas = evaluar_proceso(nombre, pid, linea_comando, proceso_padre_pid, ruta_ejecutable)
                for alerta in alertas:
                    emitir_alerta(alerta, nombre, pid, linea_comando)

            except KeyboardInterrupt:
                print("\n[*] Deteniendo sensor de procesos.")
                break
            except Exception as e:
                print(f"[!] Error: {e}")
    finally:
        pythoncom.CoUninitialize()


if __name__ == "__main__":
    monitorear_procesos()