"""
Sensor de Red - EDR Agent
Monitorea (por polling, cada 2 segundos) las conexiones de red salientes
establecidas y evalúa cada conexión nueva contra el motor de reglas.
"""
import psutil
import sys
import os
import time

# Permite importar rules_engine.py y alerts.py desde la carpeta raíz del proyecto
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rules_engine import evaluar_conexion
from alerts import emitir_alerta

INTERVALO_POLLING = 2  # segundos


def monitorear_red(cola=None):
    if cola is None:
        print("[*] Sensor de red iniciado. Escuchando conexiones salientes...")
        print("[*] Presiona Ctrl+C para detener.\n")

    conexiones_vistas = set()

    while True:
        try:
            for conexion in psutil.net_connections(kind="inet"):
                if conexion.status != "ESTABLISHED" or not conexion.raddr:
                    continue

                clave = (conexion.pid, conexion.raddr.ip, conexion.raddr.port)
                if clave in conexiones_vistas:
                    continue
                conexiones_vistas.add(clave)

                try:
                    nombre_proceso = psutil.Process(conexion.pid).name() if conexion.pid else "desconocido"
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    nombre_proceso = "desconocido"

                if cola is not None:
                    cola.put({
                        "tipo": "conexion",
                        "nombre_proceso": nombre_proceso,
                        "pid": conexion.pid,
                        "ip_remota": conexion.raddr.ip,
                        "puerto_remoto": conexion.raddr.port,
                    })
                    continue

                print(f"[*] Conexión nueva: {nombre_proceso} (PID: {conexion.pid}) -> "
                      f"{conexion.raddr.ip}:{conexion.raddr.port}")

                alertas = evaluar_conexion(nombre_proceso, conexion.pid, conexion.raddr.ip, conexion.raddr.port)
                for alerta in alertas:
                    emitir_alerta(alerta, nombre_proceso, conexion.pid, f"{conexion.raddr.ip}:{conexion.raddr.port}")

            time.sleep(INTERVALO_POLLING)

        except KeyboardInterrupt:
            print("\n[*] Deteniendo sensor de red.")
            break
        except Exception as e:
            print(f"[!] Error: {e}")


if __name__ == "__main__":
    monitorear_red()
