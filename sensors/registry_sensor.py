"""
Sensor de Registro - EDR Agent
Escucha en tiempo real (vía RegNotifyChangeKeyValue) cambios en las claves
de autoarranque del registro (Run/RunOnce) y evalúa cada valor nuevo o
modificado contra el motor de reglas.
"""
import sys
import os
import winreg
import win32api
import win32con
import win32event

# Permite importar rules_engine.py y alerts.py desde la carpeta raíz del proyecto
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rules_engine import evaluar_registro
from alerts import emitir_alerta

FILTRO_NOTIFICACION = win32api.REG_NOTIFY_CHANGE_NAME | win32api.REG_NOTIFY_CHANGE_LAST_SET

CLAVES_MONITOREADAS = [
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (win32con.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
    (win32con.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
    (win32con.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),
]


def leer_valores(hive, subkey):
    valores = {}
    with winreg.OpenKey(hive, subkey) as clave:
        _, cantidad_valores, _ = winreg.QueryInfoKey(clave)
        for i in range(cantidad_valores):
            nombre, dato, _ = winreg.EnumValue(clave, i)
            valores[nombre] = dato
    return valores


def nombre_ruta(hive, subkey):
    prefijo = "HKCU" if hive == win32con.HKEY_CURRENT_USER else "HKLM"
    return f"{prefijo}\\{subkey}"


def rearmar_notificacion(hkey, evento):
    win32api.RegNotifyChangeKeyValue(hkey, True, FILTRO_NOTIFICACION, evento, True)


def monitorear_registro(cola=None):
    if cola is None:
        print("[*] Sensor de registro iniciado. Escuchando cambios en claves Run/RunOnce...")
        print("[*] Presiona Ctrl+C para detener.\n")

    handles = []
    eventos = []
    snapshots = []

    for hive, subkey in CLAVES_MONITOREADAS:
        ruta = nombre_ruta(hive, subkey)
        try:
            hkey = win32api.RegOpenKeyEx(hive, subkey, 0, win32con.KEY_NOTIFY | win32con.KEY_READ)
        except Exception as e:
            print(f"[!] No se pudo abrir {ruta}: {e}")
            continue

        evento = win32event.CreateEvent(None, 0, 0, None)
        rearmar_notificacion(hkey, evento)

        handles.append(hkey)
        eventos.append(evento)
        snapshots.append(leer_valores(hive, subkey))
        print(f"[*] Observando: {ruta}")

    try:
        while True:
            resultado = win32event.WaitForMultipleObjects(eventos, False, win32event.INFINITE)
            indice = resultado - win32event.WAIT_OBJECT_0
            hive, subkey = CLAVES_MONITOREADAS[indice]
            ruta = nombre_ruta(hive, subkey)

            valores_nuevos = leer_valores(hive, subkey)
            valores_previos = snapshots[indice]

            for nombre, dato in valores_nuevos.items():
                if nombre not in valores_previos:
                    tipo_cambio = "creado"
                elif valores_previos[nombre] != dato:
                    tipo_cambio = "modificado"
                else:
                    continue

                if cola is not None:
                    cola.put({
                        "tipo": "registro",
                        "ruta_clave": ruta,
                        "nombre_valor": nombre,
                        "dato_valor": dato,
                        "tipo_cambio": tipo_cambio,
                    })
                    continue

                print(f"[*] Valor {tipo_cambio} en {ruta}: {nombre} = {dato}")

                alertas = evaluar_registro(ruta, nombre, dato, tipo_cambio)
                for alerta in alertas:
                    emitir_alerta(alerta, "(sensor de registro)", "-", f"{ruta}\\{nombre}")

            snapshots[indice] = valores_nuevos
            rearmar_notificacion(handles[indice], eventos[indice])

    except KeyboardInterrupt:
        print("\n[*] Deteniendo sensor de registro.")
    finally:
        for hkey in handles:
            win32api.RegCloseKey(hkey)


if __name__ == "__main__":
    monitorear_registro()
