# EDR Básico desde Cero (Windows + Python)

Agente EDR (Endpoint Detection & Response) construido desde cero en Python puro, sin depender de ningún EDR comercial. Proyecto de portafolio/aprendizaje enfocado en conceptos de detección usados en el mundo Blue Team/SOC, con sensores propios para procesos, red, archivos y registro de Windows, un motor de reglas hardcodeado, y un sistema de alertas en consola + log.

## Qué hace

El agente corre 4 sensores en paralelo, cada uno observando una fuente distinta de telemetría de Windows en tiempo real, y evalúa lo que ve contra un set de reglas de detección simples. Cuando algo matchea una regla, dispara una alerta (consola + `logs/alertas.log`).

| Sensor | Qué observa | Cómo | Detecta |
|---|---|---|---|
| **Procesos** (`sensors/process_sensor.py`) | Creación de procesos nuevos | WMI (`Win32_Process.watch_for("creation")`), basado en eventos | PowerShell con ventana oculta, comandos codificados en Base64, ejecución desde carpetas de staging (Temp/Downloads), masquerading de procesos de sistema (ej. `svchost.exe` fuera de `System32`) |
| **Red** (`sensors/network_sensor.py`) | Conexiones salientes establecidas | `psutil.net_connections()`, por polling cada 2s | Conexiones a puertos típicos de C2 (Metasploit, NetBus, IRC botnets, etc.) |
| **Archivos** (`sensors/file_sensor.py`) | Creación/modificación de archivos en carpetas sensibles (Descargas, Temp, Startup) | `watchdog`, basado en eventos (`ReadDirectoryChangesW`) | Extensiones sospechosas (`.exe`, `.ps1`, `.dll`, etc.) en Descargas/Temp, cualquier archivo nuevo en la carpeta de inicio automático |
| **Registro** (`sensors/registry_sensor.py`) | Claves de autoarranque `Run`/`RunOnce` (HKCU y HKLM) | `RegNotifyChangeKeyValue` vía `pywin32`, basado en eventos | Valores nuevos o modificados en esas claves (persistencia clásica, técnica MITRE T1547.001) |

Todos los sensores comparten:
- **`rules_engine.py`** — el motor de reglas: funciones puras (`evaluar_proceso`, `evaluar_conexion`, `evaluar_archivo`, `evaluar_registro`) que reciben los datos de un evento y devuelven una lista de alertas (severidad `MEDIA`/`ALTA`, nombre de regla, detalle). Incluye una whitelist de procesos legítimos ruidosos (`git.exe`, `docker.exe`, `code.exe`, `conhost.exe`, `chrome.exe`) para no generar ruido.
- **`alerts.py`** — recibe una alerta y la imprime en consola (con color según severidad) y la escribe en `logs/alertas.log` con timestamp.

## Arquitectura

```
┌───────────────────────────────────────────┐
│              main.py (EDR Agent)           │
│                                             │
│  ┌─────────┐┌─────────┐┌─────────┐┌───────┐│
│  │ Sensor  ││ Sensor  ││ Sensor  ││Sensor ││
│  │Procesos ││  Red    ││Archivos ││Registro││
│  │ (WMI)   ││(psutil) ││(watchdog)││(regnotify)│
│  └────┬────┘└────┬────┘└────┬────┘└───┬───┘│
│       └──────────┴──────────┴──────────┘    │
│                      ▼                       │
│           queue.Queue (cola central)         │
│                      ▼                       │
│         Hilo consumidor → rules_engine.py    │
│                      ▼                       │
│           alerts.py (consola + log)          │
└───────────────────────────────────────────┘
```

Cada sensor corre en su propio hilo (`threading`) y empuja los eventos que detecta a una cola central. Un único hilo consumidor lee de esa cola, evalúa cada evento contra la regla correspondiente y emite la alerta si aplica — al ser un solo consumidor, no hay condiciones de carrera entre sensores escribiendo al mismo log.

Cada sensor **también se puede correr de forma independiente** (`python sensors/nombre_sensor.py`), útil para debug o para demostrar un sensor en particular sin levantar todo el agente. En modo standalone evalúa y alerta directo, sin pasar por la cola.

## Estructura del proyecto

```
edr-project/
├── main.py              ← punto de entrada: levanta los 4 sensores + hilo consumidor
├── rules_engine.py       ← motor de reglas de detección
├── alerts.py             ← sistema de alertas (consola + logs/alertas.log)
├── sensors/
│   ├── process_sensor.py
│   ├── network_sensor.py
│   ├── file_sensor.py
│   └── registry_sensor.py
└── logs/
    └── alertas.log       ← se genera automáticamente al disparar la primera alerta
```

## Requisitos

- Windows (usa APIs nativas de Windows: WMI, registro)
- Python 3.11+ (probado con 3.14)
- Librerías: `pywin32`, `wmi`, `psutil`, `watchdog`

## Clonar y correr

```bash
git clone <url-del-repo>
cd edr-project
pip install pywin32 wmi psutil watchdog
```

En Windows con Python 3.14+, si `pywin32` no termina de configurarse solo, correr el postinstall manualmente desde la carpeta `Scripts` del intérprete:

```powershell
& "<ruta-del-interprete>\Scripts\pywin32_postinstall.exe" -install
```

**Importante:** hay que abrir la terminal (o VS Code) **como Administrador** — el sensor de procesos (WMI) y el de registro necesitan privilegios elevados para funcionar.

### Correr el agente completo

```bash
python main.py
```

Levanta los 4 sensores a la vez. Solo se imprimen las alertas disparadas (no el feed crudo de cada evento, para no saturar la consola). `Ctrl+C` para detener.

### Correr un sensor individual

Útil para probar o demostrar un sensor puntual:

```bash
python sensors/process_sensor.py
python sensors/network_sensor.py
python sensors/file_sensor.py
python sensors/registry_sensor.py
```

En modo standalone cada uno imprime también el feed de eventos crudos que va viendo, no solo las alertas.

## Limitaciones conocidas

Documentadas durante el desarrollo, relevantes para entender el alcance real del proyecto frente a un EDR comercial:

- **WMI vs ETW**: el sensor de procesos puede perderse procesos de vida muy corta (WMI no siempre alcanza a leer `CommandLine`, o directamente no captura el evento de creación a tiempo). Los EDR comerciales usan ETW para esto.
- **Polling en el sensor de red**: al no existir un evento nativo de "nueva conexión" en Windows accesible fácilmente desde Python, el sensor de red usa polling cada 2 segundos — una conexión de vida muy corta puede pasar entre dos ciclos y no detectarse.
- **Sin atribución de proceso en archivos/registro**: `watchdog` y `RegNotifyChangeKeyValue` informan *qué* cambió, pero no *qué proceso* lo causó. Esa correlación, en EDRs reales, viene de ETW/Sysmon o minifilter drivers.

## Estado del proyecto

Los 4 sensores, el motor de reglas y la integración vía `main.py` están completos y probados (incluyendo una ronda de validación manual mapeada a técnicas MITRE ATT&CK). Pendiente: informe técnico final.
