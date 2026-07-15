"""
Motor de Reglas - EDR Agent
Reglas simples hardcodeadas para detectar patrones sospechosos
en la creación de procesos.
"""
import os

# Procesos legítimos conocidos que generan mucho ruido (git, docker, VS Code, etc.)
# Estos NO disparan alertas, pero sí se siguen registrando.
WHITELIST_PROCESOS = {
    "git.exe",
    "docker.exe",
    "code.exe",
    "conhost.exe",
    "chrome.exe",
}

# Procesos "de sistema" que deberían correr SOLO desde System32.
# Si aparecen desde otra ruta, es una técnica clásica llamada masquerading.
PROCESOS_SISTEMA_CRITICOS = {
    "svchost.exe",
    "lsass.exe",
    "csrss.exe",
    "winlogon.exe",
    "services.exe",
}

# Puertos remotos comúnmente asociados a herramientas de post-explotación / C2.
PUERTOS_SOSPECHOSOS_C2 = {
    4444,   # Metasploit / Meterpreter (puerto por defecto)
    1337, 31337,  # clásicos de backdoors/"elite"
    12345,  # NetBus
    6666, 6667,   # IRC (usado históricamente por botnets)
    5555,   # ADB / usado por varios RATs
    9001,   # Tor / staging de payloads
}

# Extensiones que, al aparecer en carpetas de staging (Descargas, Temp), son típicas de droppers/payloads.
EXTENSIONES_SOSPECHOSAS = {
    ".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".dll", ".jar", ".lnk"
}


def evaluar_proceso(nombre, pid, linea_comando, padre_pid, ruta_ejecutable=None):
    """
    Evalúa un proceso recién creado contra las reglas de detección.
    Retorna una lista de alertas (vacía si no hay nada sospechoso).
    """
    alertas = []
    nombre_lower = (nombre or "").lower()
    cmdline_lower = (linea_comando or "").lower()

    # Si el proceso está en la whitelist, no evaluamos más reglas sobre él
    if nombre_lower in WHITELIST_PROCESOS:
        return alertas

    # Regla 1: PowerShell con ventana oculta
    if "-windowstyle" in cmdline_lower and "hidden" in cmdline_lower:
        alertas.append({
            "severidad": "MEDIA",
            "regla": "PowerShell oculto",
            "detalle": "Proceso ejecutado con ventana oculta (-WindowStyle Hidden)"
        })

    # Regla 2: PowerShell con comando codificado en Base64
    if "-encodedcommand" in cmdline_lower or " -enc " in cmdline_lower:
        alertas.append({
            "severidad": "ALTA",
            "regla": "Comando codificado",
            "detalle": "PowerShell ejecutando un payload ofuscado en Base64"
        })

    # Regla 3: Ejecución desde carpetas de staging típicas de malware
    rutas_sospechosas = ["\\temp\\", "\\appdata\\local\\temp\\", "\\downloads\\"]
    for ruta in rutas_sospechosas:
        if ruta in cmdline_lower:
            alertas.append({
                "severidad": "MEDIA",
                "regla": "Ejecución desde carpeta temporal",
                "detalle": f"El proceso corre desde una ruta típica de staging: {ruta.strip(chr(92))}"
            })
            break

    # Regla 4: Masquerading - nombre de proceso de sistema fuera de System32
    if nombre_lower in PROCESOS_SISTEMA_CRITICOS:
        if ruta_ejecutable and "system32" not in ruta_ejecutable.lower():
            alertas.append({
                "severidad": "ALTA",
                "regla": "Posible masquerading",
                "detalle": f"{nombre} corriendo fuera de System32 (ruta: {ruta_ejecutable})"
            })

    return alertas


def evaluar_archivo(ruta_archivo, tipo_evento, es_carpeta_inicio):
    """
    Evalúa un evento de sistema de archivos (creación/modificación) contra las reglas de detección.
    Retorna una lista de alertas (vacía si no hay nada sospechoso).
    """
    alertas = []
    _, extension = os.path.splitext(ruta_archivo)
    extension_lower = extension.lower()

    # Regla: cualquier archivo nuevo o modificado en una carpeta de inicio automático
    if es_carpeta_inicio:
        alertas.append({
            "severidad": "ALTA",
            "regla": "Persistencia en carpeta de inicio",
            "detalle": f"Archivo {tipo_evento} en carpeta Startup: {ruta_archivo}"
        })
        return alertas

    # Regla: extensión sospechosa apareciendo en una carpeta de staging (Descargas, Temp)
    if extension_lower in EXTENSIONES_SOSPECHOSAS:
        alertas.append({
            "severidad": "MEDIA",
            "regla": "Extensión sospechosa en carpeta de staging",
            "detalle": f"Archivo {tipo_evento}: {ruta_archivo}"
        })

    return alertas


def evaluar_conexion(nombre_proceso, pid, ip_remota, puerto_remoto):
    """
    Evalúa una conexión de red saliente contra las reglas de detección.
    Retorna una lista de alertas (vacía si no hay nada sospechoso).
    """
    alertas = []
    nombre_lower = (nombre_proceso or "").lower()

    # Si el proceso está en la whitelist, no evaluamos más reglas sobre él
    if nombre_lower in WHITELIST_PROCESOS:
        return alertas

    # Regla: conexión saliente a un puerto típico de C2
    if puerto_remoto in PUERTOS_SOSPECHOSOS_C2:
        alertas.append({
            "severidad": "ALTA",
            "regla": "Puerto típico de C2",
            "detalle": f"Conexión saliente a {ip_remota}:{puerto_remoto}, puerto asociado a herramientas de post-explotación"
        })

    return alertas


def evaluar_registro(ruta_clave, nombre_valor, dato_valor, tipo_cambio):
    """
    Evalúa un cambio en una clave de registro de autoarranque (Run/RunOnce)
    contra las reglas de detección. Retorna una lista de alertas.
    """
    alertas = []

    alertas.append({
        "severidad": "ALTA",
        "regla": "Persistencia vía registro (Run key)",
        "detalle": f"Valor {tipo_cambio} en {ruta_clave}: {nombre_valor} = {dato_valor}"
    })

    return alertas