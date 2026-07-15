"""
EDR Agent - Punto de entrada principal
Corre los 4 sensores (procesos, red, archivos, registro) en paralelo,
cada uno en su propio hilo, empujando eventos a una cola central que
un hilo consumidor evalúa contra el motor de reglas y reporta alertas.
"""
import threading
import queue
import time

from sensors.process_sensor import monitorear_procesos
from sensors.network_sensor import monitorear_red
from sensors.file_sensor import monitorear_archivos
from sensors.registry_sensor import monitorear_registro
from rules_engine import evaluar_proceso, evaluar_conexion, evaluar_archivo, evaluar_registro
from alerts import emitir_alerta


def procesar_proceso(evento):
    alertas = evaluar_proceso(
        evento["nombre"], evento["pid"], evento["linea_comando"],
        evento["padre_pid"], evento["ruta_ejecutable"]
    )
    for alerta in alertas:
        emitir_alerta(alerta, evento["nombre"], evento["pid"], evento["linea_comando"])


def procesar_conexion(evento):
    alertas = evaluar_conexion(
        evento["nombre_proceso"], evento["pid"], evento["ip_remota"], evento["puerto_remoto"]
    )
    for alerta in alertas:
        emitir_alerta(alerta, evento["nombre_proceso"], evento["pid"],
                       f"{evento['ip_remota']}:{evento['puerto_remoto']}")


def procesar_archivo(evento):
    alertas = evaluar_archivo(evento["ruta_archivo"], evento["tipo_evento"], evento["es_carpeta_inicio"])
    for alerta in alertas:
        emitir_alerta(alerta, "(sensor de archivos)", "-", evento["ruta_archivo"])


def procesar_registro(evento):
    alertas = evaluar_registro(
        evento["ruta_clave"], evento["nombre_valor"], evento["dato_valor"], evento["tipo_cambio"]
    )
    for alerta in alertas:
        emitir_alerta(alerta, "(sensor de registro)", "-", f"{evento['ruta_clave']}\\{evento['nombre_valor']}")


DESPACHADORES = {
    "proceso": procesar_proceso,
    "conexion": procesar_conexion,
    "archivo": procesar_archivo,
    "registro": procesar_registro,
}


def hilo_consumidor(cola):
    while True:
        evento = cola.get()
        despachador = DESPACHADORES.get(evento["tipo"])
        if despachador:
            despachador(evento)


def main():
    cola_eventos = queue.Queue()

    hilos = [
        threading.Thread(target=monitorear_procesos, kwargs={"cola": cola_eventos}, daemon=True, name="sensor-procesos"),
        threading.Thread(target=monitorear_red, kwargs={"cola": cola_eventos}, daemon=True, name="sensor-red"),
        threading.Thread(target=monitorear_archivos, kwargs={"cola": cola_eventos}, daemon=True, name="sensor-archivos"),
        threading.Thread(target=monitorear_registro, kwargs={"cola": cola_eventos}, daemon=True, name="sensor-registro"),
        threading.Thread(target=hilo_consumidor, args=(cola_eventos,), daemon=True, name="motor-reglas"),
    ]

    print("[*] EDR Agent iniciado. 4 sensores activos (procesos, red, archivos, registro).")
    print("[*] Presiona Ctrl+C para detener.\n")

    for hilo in hilos:
        hilo.start()

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[*] Deteniendo EDR Agent.")


if __name__ == "__main__":
    main()
