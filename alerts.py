"""
Sistema de Alertas - EDR Agent
Muestra las alertas detectadas de forma clara en consola
y las guarda en un archivo log.
"""
import datetime
import os

LOG_PATH = os.path.join("logs", "alertas.log")

# Colores ANSI simples para consola
COLOR_ALTA = "\033[91m"    # rojo
COLOR_MEDIA = "\033[93m"   # amarillo
COLOR_RESET = "\033[0m"


def emitir_alerta(alerta, nombre_proceso, pid, linea_comando):
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    color = COLOR_ALTA if alerta["severidad"] == "ALTA" else COLOR_MEDIA

    mensaje_consola = (
        f"\n{color}[ALERTA {alerta['severidad']}] {alerta['regla']}{COLOR_RESET}\n"
        f"    Proceso: {nombre_proceso} (PID: {pid})\n"
        f"    Detalle: {alerta['detalle']}\n"
        f"    Comando: {linea_comando}\n"
    )
    print(mensaje_consola)

    mensaje_log = (
        f"[{timestamp}] [{alerta['severidad']}] {alerta['regla']} | "
        f"Proceso: {nombre_proceso} (PID: {pid}) | Comando: {linea_comando}\n"
    )
    with open(LOG_PATH, "a", encoding="utf-8") as f:
        f.write(mensaje_log)