<div align="center">

# APEX SENTINEL — Anubis OS

**Sistema operativo táctico de terminal para trabajo en campo.**
Sin GUI, sin mouse: Python, hardware RF y un teclado.

[![CI](https://github.com/bernalmariano457-hash/Sentinel-Anubis-os-/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/bernalmariano457-hash/Sentinel-Anubis-os-/actions/workflows/ci.yml)
[![codecov](https://codecov.io/gh/bernalmariano457-hash/Sentinel-Anubis-os-/branch/master/graph/badge.svg)](https://codecov.io/gh/bernalmariano457-hash/Sentinel-Anubis-os-)
![Versión](https://img.shields.io/badge/versi%C3%B3n-2.4.0-informational)
![Python](https://img.shields.io/badge/Python-3.11%2B-blue)
![Plataforma](https://img.shields.io/badge/Plataforma-uConsole%20%7C%20Kali%20%7C%20Termux-green)
[![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)](https://github.com/astral-sh/ruff)
[![Licencia](https://img.shields.io/badge/Licencia-MIT%20modificada%20(sin%20reventa)-yellow)](LICENSE)

</div>

---

## Contenido

[Vista previa](#vista-previa) · [¿Qué es?](#qué-es) · [Características](#características) · [Arquitectura](#arquitectura) · [Instalación](#instalación) · [Comandos](#comandos) · [Tactical SOC](#tactical-soc-en-detalle) · [Roles y acceso](#roles-y-control-de-acceso) · [CLI forense](#cli-forense) · [Seguridad](#seguridad) · [Hardware](#hardware-objetivo) · [Desarrollo](#desarrollo-y-pruebas) · [Roadmap](#roadmap) · [Changelog](CHANGELOG.md) · [Uso responsable y licencia](#uso-responsable-y-licencia)

---

## Vista previa

```text
╔══════════════════════════════════════════════════════════════════╗
║          APEX SENTINEL  v2.4  —  ANUBIS OS                       ║
║          Sistema Operativo Táctico  ·  uConsole Edition          ║
╚══════════════════════════════════════════════════════════════════╝

  AnubisOS@Sentinel~# (): status

  MÓDULOS           ESTADO
  ──────────────────────────────────────────
  SOC Táctico       DRY-RUN  ·  vigilando red
  RF / SDR          RTL-SDR V3  ·  1246 MHz
  Network           wlan0mon  ·  activo
  Bluetooth         BLE  ·  disponible
  Forense           Ed25519  ·  cadena de custodia activa
  OSINT             disponible
  Power             SoC 45°C  ·  Bat 78%  ·  Duty 100%

  AnubisOS@Sentinel~# (): soc start --simulate
  [+] SOC táctico activo — modo: DRY-RUN (simulando bloqueo)

  [SOC] ALERTA CRÍTICA: ET SCAN Potential SSH Scan desde 192.168.1.100
  [*] Evidencia firmada y sellada en custodia (Ed25519).
```

> Salida ilustrativa: los valores varían según tu hardware y configuración.

## ¿Qué es?

Una herramienta de seguridad portátil construida para la **ClockworkPi uConsole**: una consola clamshell con teclado físico que cabe en una mochila. El objetivo es un sistema que arranque rápido, no dependa de entorno gráfico y tenga integración real con hardware SDR sin adaptadores.

Anubis OS no es un *wrapper* de Kali. Tiene su propio ciclo de autenticación, su propia interfaz de terminal construida con [Rich](https://github.com/Textualize/rich) y módulos de dominio independientes que se cargan al arrancar según el hardware disponible.

**Novedades de la v2.4**

- **Tactical SOC (SOAR):** detecta ataques en tiempo real, responde de forma autónoma y bloquea al atacante en el firewall del kernel (nftables, con caducidad y anti-flapping).
- **Cadena de custodia criptográfica:** cada artefacto se hashea, se firma con Ed25519 y se registra en un log encadenado, de modo que cualquier alteración posterior sea detectable.
- **Roles y control de acceso:** tres niveles de operador (admin, operador, observador); los comandos sensibles se verifican en un único punto de despacho antes de ejecutarse.
- **Recuperación del vault:** una llave de recuperación de un solo uso permite restablecer la passphrase del vault sin perder la evidencia cifrada que ya tenías.
- **Cifrado AES-256-GCM** en el módulo de seguridad, con detección automática de archivos cifrados con el esquema anterior (sin necesidad de migrarlos a mano).
- **Auditoría continua:** `pip-audit` y `bandit` corren en cada push y cada lunes en el CI; las excepciones a una vulnerabilidad conocida caducan solas si no se revisan.

Corre en la uConsole, en Kali / Debian, en Termux (Android) y en Docker.

## Características

### Tactical SOC (Security Orchestration, Automation and Response)

Un motor de respuesta autónoma pensado para operar en el borde (*Edge SOAR*).

- **Ingesta eficiente:** sigue el `eve.json` de Suricata como un `tail -F` con *offset*, sin gastar CPU ni batería de más. Arranca al final del archivo (no reprocesa historial), tolera líneas escritas a medias y detecta la rotación del log.
- **Respuesta autónoma:** ante una alerta crítica bloquea la IP atacante en el kernel con **nftables** (iptables como respaldo) en modo `--live`.
- **Anti-flapping en el kernel:** los bloqueos caducan solos, son idempotentes y se alargan en reincidentes (5 min → 15 min → 45 min … hasta 24 h).
- **Guardrails:** modo *dry-run* por defecto, *cooldown* por IP y protección automática de tus IP críticas (ver [detalle](#tactical-soc-en-detalle)).
- **Asincronía:** un `AsyncRuntime` compartido evita asfixiar el procesador del CM4.

### Cadena de custodia y forense criptográfico

- **Hashing en streaming:** cada archivo capturado (audio, IQ, logs) se hashea con SHA-256 mientras se escribe, sin cargarlo en RAM.
- **Firmas Ed25519:** el operador firma cada artefacto; si cambia un solo byte, la firma deja de validar.
- **Custody log:** registro *append-only* encadenado por hashes; cada entrada incluye `prev_hash` para detectar borrados o ediciones del historial.
- **Vault de evidencia:** cifrado en reposo con Argon2id y AES-GCM.
- **Auto-lockdown:** si el monitor de integridad detecta que los archivos del sistema (baseline) cambiaron, bloquea la ejecución de comandos.
- **Empaquetado y reportes:** paquetes `.sae` verificables y reportes en JSON y PDF.

### Dominios

| Dominio | Qué incluye |
|---|---|
| **RF / SDR** | RTL-SDR, FFT, *waterfall*, demodulación, ADS-B, NOAA APT, grabación y reproducción IQ, `MockSDR` para trabajar sin hardware |
| **Red** | Escaneo ARP / Nmap, *sweep* ICMP, puertos, *sniffer*, radar Wi-Fi por RSSI, triangulación Wi-Fi, Evil Twin |
| **Bluetooth LE** | Escaneo BLE y mapa radar en tiempo real, fusión Wi-Fi + BLE |
| **Geo / OSINT** | Geolocalización, GPS en fotos (EXIF), KML / GeoJSON, CVE / NVD, reconocimiento pasivo |
| **Forense** | Triaje móvil, *file carving*, captura de red con custodia, borrado de emergencia |
| **Energía** | Temperatura, batería y *throttling* térmico (`PowerManager`) |
| **Extensible** | Plugins de terceros con recarga en caliente |

## Arquitectura

```text
Main.py (ApexSentinel)
├── core/
│   ├── command_handler.py + cmd_*.py  ← despacho de comandos por dominio (mixins)
│   ├── ModuleRegistry.py    ← carga declarativa de módulos en runtime
│   ├── async_runtime.py     ← motor asíncrono compartido (hilos y loops)
│   ├── tactical_soc.py      ← ingesta de alertas y motor de respuesta (SOAR)
│   ├── kernel_firewall.py   ← bloqueos en nftables con caducidad y anti-flapping
│   ├── soc_manager.py       ← puente entre el SOC y la interfaz de terminal
│   ├── evidence_bridge.py   ← firma criptográfica y cadena de custodia
│   ├── forensic_bridge.py   ← monitor de integridad del sistema (baseline)
│   ├── auth.py              ← bcrypt · lockout persistente
│   ├── roles.py             ← roles de operador y permisos por comando (RBAC)
│   ├── Security.py          ← cifrado AES-256-GCM de archivos sensibles
│   ├── GestorProyectos.py   ← workspaces de operación · evidencias
│   ├── PluginSystem.py      ← plugins de terceros · hot-reload
│   ├── sentinel_ui.py       ← componentes Rich reutilizables
│   ├── log_sistema.py       ← logging con niveles · auditoría · rotación
│   ├── sdr_broker.py        ← acceso único al SDR · time-slicing
│   └── power_manager.py     ← gestión térmica · batería · throttling
│
├── src/sentinel/            ← NÚCLEO FORENSE (aislado)
│   ├── integrity/           ← hashing SHA-256 · firmas Ed25519 · baseline
│   ├── custody/             ← cadena de custodia (hash-chain append-only)
│   ├── security/            ← vault cifrado (Argon2id) · auto-lockdown
│   ├── packaging/           ← empaquetado de evidencia (.sae)
│   ├── reporting/           ← reportes JSON y PDF
│   └── cli.py               ← CLI forense (python -m sentinel.cli)
│
├── modules/
│   ├── rf/                  ← RTL-SDR · FFT · waterfall · ADS-B · NOAA
│   ├── network/             ← radar Wi-Fi · escaneo · sniffer · Evil Twin · Bluetooth LE
│   ├── geo/                 ← GeoPrecise · GeomapSentinel · KML · GeoJSON
│   ├── forense/             ← EXIF · triaje móvil · stealth · panic
│   ├── osint/               ← CVE lookup · geolocalización · reconocimiento
│   ├── audit/               ← Rubber Ducky HID · credenciales
│   ├── integrity/           ← hash-chain
│   └── reporte/             ← exportación · timeline
│
├── plugins/                 ← módulos de terceros (ver plugins/README.md)
└── tests/                   ← pruebas sin hardware
```

## Instalación

**Requisitos:** Python 3.11 o superior. El RTL-SDR es opcional (sin él, el módulo RF puede trabajar en modo simulado).

### Auto-detect (recomendado)

```bash
git clone https://github.com/bernalmariano457-hash/Sentinel-Anubis-os-.git Sentinel-Anubis-os
cd Sentinel-Anubis-os
chmod +x install.sh && ./install.sh
```

El script detecta la plataforma (uConsole, Kali o Termux) e instala solo las dependencias de ese entorno.

### Manual, por plataforma

En Kali / Debian recientes usa un entorno virtual (`python -m venv .venv && source .venv/bin/activate`).

| Plataforma | Instalación |
|---|---|
| **Kali / Debian** | `pip install -e ".[kali]"` (completa) o `pip install -e ".[network,rtlsdr]"` (mínima) |
| **ClockworkPi uConsole** | `pip install -e ".[uconsole]"` — red, RTL-SDR, ADS-B, NOAA, Bluetooth, geo, OSINT, forense |
| **Android (Termux)** | `pkg install python rtl-sdr` y luego `pip install -e ".[termux]" --break-system-packages` |
| **Desarrollo** | `pip install -e ".[all]"` |

Después, `python Main.py`. El primer arranque configura la contraseña maestra; las siguientes veces entra directo.

### Docker

```bash
docker build -t anubis-os .
docker run -it --rm anubis-os                                   # interfaz de terminal
docker run -it --rm --cap-add=NET_ADMIN --cap-add=NET_RAW \
           --network host anubis-os                             # SOC y escaneos
```

> La imagen incluye `iptables`. Para que el SOC bloquee con nftables dentro del contenedor, añade el paquete `nftables` al `Dockerfile`.

## Comandos

Escribe `help` (o `?`) dentro de Sentinel para ver el menú completo. Resumen:

### Sistema

| Comando | Descripción |
|---|---|
| `help` / `?` | Menú de ayuda |
| `status` | Estado del sistema y módulos cargados |
| `logs` · `hora` · `files` | Historial de eventos · hora · explorar directorio |
| `power` · `temp` · `bat` · `throttle on\|off` | Energía, temperatura, batería y *throttling* |
| `operador ...` | Gestión de operadores y roles (ver [detalle](#roles-y-control-de-acceso)) |
| `clear` / `cls` · `exit` | Limpiar pantalla · cerrar Sentinel |

### SOC (respuesta autónoma)

| Comando | Descripción |
|---|---|
| `soc start` | Monitorea el `eve.json` de Suricata y **solo avisa** (*dry-run*) |
| `soc start --simulate` | Igual, con ataques falsos de prueba |
| `soc start --live` | **Bloquea de verdad** las IP atacantes (nftables) |
| `soc stop` · `soc status` | Detener · ver estado y contadores |
| `soc bloqueos` | Lista las IP bloqueadas y cuánto les queda |
| `soc desbloquear <ip>` | Quita el bloqueo de una IP (`--todo` para todas, pide confirmación) |

### Red y Bluetooth

| Comando | Descripción |
|---|---|
| `scan` · `advscan` | Escaneo ARP · escaneo avanzado (Nmap) |
| `portscan` · `sweep` · `sniff` | Puertos TCP · barrido ICMP · captura de paquetes |
| `radar` | Radar Wi-Fi por RSSI en tiempo real (salir con `q`, `Esc` o `Enter`) |
| `wifitri` | Triangulación Wi-Fi por RSSI |
| `btjumper` · `btmapa` | Escaneo BLE · mapa radar BLE en tiempo real |

### RF / SDR

| Comando | Descripción |
|---|---|
| `spectrum` / `sa` | Analizador de espectro en tiempo real |
| `rfscan` · `rfbarrido` · `rfbandas` | Escaneo de frecuencias · barrido por rango · todas las bandas |
| `rfmenu` · `rfstats` · `rfstatus` | Menú RF · estadísticas · estado del hardware |
| `radio` | Escuchar y demodular señal |
| `rfgrabar` · `rfplay` | Grabar señal IQ (firmada automáticamente) · reproducirla |
| `adsb` · `noaa` | Aeronaves (ADS-B) · imágenes de satélite NOAA APT 137 MHz |

### Auditoría ofensiva

| Comando | Descripción |
|---|---|
| `audit` · `vulnscan` · `sqlcheck` | Credenciales · vulnerabilidades · inyección SQL |
| `wifi` · `eviltwin` | Auditoría Wi-Fi · portal cautivo con captura forense |
| `phishing` · `ducky` | Clonado de páginas · payloads USB tipo Rubber Ducky |

### Forense, proyectos e inteligencia

| Comando | Descripción |
|---|---|
| `geofoto` · `locate` | GPS en fotos (EXIF) · localización por IP o GPS |
| `mobile` · `mobile-deep` | Triaje de dispositivos móviles |
| `recover` · `recover ver <id>` | *File carving* (`.dd` / `.img` o `/dev/sdX`) · resultados de un job |
| `forense start\|stop\|status` | Captura de red con cadena de custodia |
| `view` · `stealth` | Leer archivo forense · verificar identidad digital |
| `panic` | Borrado de emergencia |
| `proyecto nuevo\|cargar\|lista\|estado` | Gestión de workspaces de operación |
| `reporte` | Reporte completo (con firmas criptográficas) |
| `osint` · `cve` | Reconocimiento pasivo · búsqueda en CVE / NVD |
| `jobs` · `plugins` · `plugins reload` | Cola de tareas · plugins cargados · recarga en caliente |

## Tactical SOC en detalle

### Modos de ejecución

| Comando | Origen de las alertas | ¿Bloquea? |
|---|---|---|
| `soc start` | `eve.json` de Suricata (`/var/log/suricata/eve.json`) | No (*dry-run*) |
| `soc start --simulate` | Alertas falsas de prueba | No |
| `soc start --live` | `eve.json` de Suricata | **Sí** |
| `soc start --live --simulate` | Alertas falsas de prueba | **Sí**, sobre IP de ejemplo (`192.168.1.100`, `10.0.0.50`). Úsalo solo para probar nftables |

### Guardrails

- **Dry-run por defecto.** Solo bloquea si pides `--live`.
- **Solo severidad crítica** (Suricata severidad 1) dispara una respuesta.
- **IP protegidas automáticamente:** loopback, las IP propias del equipo, la puerta de enlace, los servidores DNS y la IP desde la que estás conectado por SSH. Un atacante no puede usar un origen falsificado para dejarte sin red.
- **Cooldown de 30 s** por IP.
- **Bloqueos con caducidad en el kernel:** el *set* de nftables expira las entradas aunque Sentinel se detenga; las alertas que llegan mientras la IP ya está bloqueada no cuentan como reincidencia.
- **Evidencia:** cada respuesta se firma y se sella en la cadena de custodia.

### Requisitos para `--live`

```bash
sudo apt install nftables
sudo visudo -f /etc/sudoers.d/sentinel
# agrega (cambia <usuario> por el tuyo):
#   <usuario> ALL=(root) NOPASSWD: /usr/sbin/nft
```

Sin ese permiso, `sudo` fallará con un aviso claro en lugar de quedarse esperando una contraseña. Si `nft` no está instalado se usa `iptables` como respaldo (sin caducidad automática).

### Gestionar los bloqueos

```text
soc bloqueos                   # IP bloqueadas y tiempo restante
soc desbloquear 203.0.113.9    # quitar una
soc desbloquear --todo         # quitar todas (pide confirmación)
```

También puedes inspeccionarlos con nftables: `sudo nft list set inet sentinel_soc bloqueadas_v4`.

## Roles y control de acceso

Cada operador tiene un rol, y cada comando sensible pide un permiso concreto antes de ejecutarse. La verificación ocurre en un único punto del despachador, no repartida por los comandos.

| Rol | Puede |
|---|---|
| `admin` | Todo, incluida la gestión de operadores |
| `operador` | Iniciar el SOC (`soc start`) y usar las herramientas ofensivas (`phishing`, `ducky`, `eviltwin`) |
| `observador` | Solo comandos de lectura (`status`, `logs`, `soc status`…) |

Permisos existentes: iniciar y detener el SOC, desbloquear IP, aprobar plugins, usar herramientas ofensivas, borrado de emergencia (`panic`) y gestionar operadores. Un `admin` nunca puede quedar sin reemplazo: el sistema rechaza eliminar, desactivar o quitarle el rol al último administrador activo.

```text
operador lista                  # operadores existentes y su rol
operador yo                     # tu propio operador y rol
operador add op-nuevo operador  # crear uno nuevo (admin)
operador rol op-nuevo admin     # cambiar su rol (admin)
operador passwd                 # cambiar tu propia contraseña
operador reset op-nuevo         # restablecer la de alguien más (admin)
operador desactivar op-nuevo    # desactivar sin borrar (admin)
operador quitar op-nuevo        # eliminar (admin)
```

Cambiar el rol, quitar, (des)activar o restablecer la contraseña de alguien pide volver a autenticarte primero. En modo no interactivo (systemd), el operador se toma de la variable `SENTINEL_OPERATOR`, bajo la premisa de que quien controla el entorno del proceso ya controla el equipo.

## CLI forense

El núcleo forense (`src/sentinel`) incluye su propia CLI para firmar, cifrar y empaquetar evidencia:

```bash
export PYTHONPATH=src            # solo si Python no encuentra el módulo `sentinel`

python -m sentinel.cli keygen --name "Tu Nombre" --operator-id op-ejemplo --output operator.pub
python -m sentinel.cli vault-setup --workspace ./workspace --operator-id op-ejemplo
python -m sentinel.cli baseline create --workspace ./workspace --operator-id op-ejemplo
python -m sentinel.cli lock   --workspace ./workspace --operator-id op-ejemplo   # cifra la evidencia
python -m sentinel.cli unlock --workspace ./workspace --operator-id op-ejemplo
python -m sentinel.cli pack   --workspace ./workspace --operator-id op-ejemplo \
        --operation-id OP-001 --output evidencia.sae
python -m sentinel.cli verify evidencia.sae --operator operator.pub
```

Otros comandos: `show-operator`, `status`, `report`. La llave privada se guarda en el *keyring* del sistema; la passphrase del vault debe tener al menos 16 caracteres. Para amenazas y modelo de datos, consulta [`docs/forensics`](docs/forensics).

### Si pierdes la passphrase del vault

La llave real de cifrado no depende solo de la passphrase: también se envuelve con una llave de recuperación de un solo uso, generada aparte.

```bash
python -m sentinel.cli vault-recovery-create --workspace ./workspace
# Se muestra UNA sola vez. Guárdala fuera del equipo (no queda guardada en ningún lado).

python -m sentinel.cli vault-recover --workspace ./workspace
# Pide la llave de recuperación y una passphrase nueva; la evidencia cifrada no se toca.

python -m sentinel.cli vault-backup --workspace ./workspace --dest /ruta/segura/vault.json
# Copia de las llaves envueltas (no de la evidencia), por si el workspace se pierde.
```

Sin la llave de recuperación guardada de antemano, perder la passphrase sí vuelve a significar perder la evidencia: créala apenas termines `vault-setup`.

## Seguridad

- **bcrypt** con *salt* autogenerado; migra desde SHA-256 legacy en el primer login.
- **Lockout persistente** entre sesiones.
- **Roles por operador (RBAC):** admin / operador / observador; los comandos sensibles se verifican en un único punto antes de ejecutarse, y nunca puede quedar el sistema sin un administrador activo.
- **Argon2id + AES-GCM:** cifrado del vault de evidencia en reposo, con llave de recuperación de un solo uso para no perder la evidencia si se pierde la passphrase.
- **AES-256-GCM** en el módulo de seguridad general (`core/Security.py`), con detección automática de archivos cifrados con el esquema anterior.
- **Firmas Ed25519:** autenticidad e integridad de la evidencia capturada.
- **Cadena de custodia (hash-chain):** registro que delata cualquier alteración.
- **Auto-lockdown:** si el sistema se compromete, se congela y bloquea comandos.
- **Modo systemd:** autenticación no interactiva para arranque desatendido.
- **Auditoría continua:** `pip-audit` (dependencias) y `bandit` (código) corren en cada push y una vez por semana en el CI; ver [`CRYPTO.md`](CRYPTO.md) para el detalle del cifrado.

Para reportar una vulnerabilidad, lee [`security.md`](security.md).

## Hardware objetivo

**ClockworkPi uConsole + RTL-SDR V3.** La uConsole es la razón por la que este proyecto tiene la forma que tiene: terminal puro, teclado físico y cabe en una mochila. Su puerto de expansión acepta el RTL-SDR directamente, sin adaptadores ni hubs.

Se desarrolla y prueba en la uConsole (CM4) con Kali Linux, y también en Termux y Windows usando `MockSDR` y `FeedSimulado` para las partes de RF y red.

> **Nota sobre el radar:** usa caracteres Braille. Si ves cuadritos en lugar de puntos, instala fuentes con soporte Unicode (`sudo apt install fonts-dejavu fonts-noto-core`) y reabre la terminal.

## Desarrollo y pruebas

```bash
git clone https://github.com/bernalmariano457-hash/Sentinel-Anubis-os-.git Sentinel-Anubis-os
cd Sentinel-Anubis-os
pip install -e ".[all]"
```

| Comando | Qué hace |
|---|---|
| `make test` | Pruebas sin hardware |
| `make test-cov` | Pruebas con cobertura |
| `make test-hardware` | Pruebas que requieren hardware |
| `make lint` · `make typecheck` | Ruff · tipos |
| `make format` | Corrige y formatea con Ruff |
| `make audit` | Dependencias (`pip-audit`) + código (`bandit`) |
| `make check` | Lint + tipos + pruebas (equivalente al CI) |
| `make run` | Arrancar Sentinel |

La batería de pruebas corre sin hardware ni red real (RTL-SDR y SDR se simulan con `MockSDR`).

## Roadmap

**Completado**

- [x] Autenticación bcrypt con migración desde SHA-256 legacy y *lockout* persistente
- [x] `ModuleRegistry`: carga declarativa con *fallback* silencioso
- [x] Motor RF: FFT, *waterfall*, demodulación, ADS-B y `MockSDR`
- [x] `SDRBroker` (acceso único al SDR con *time-slicing*) y `PowerManager`
- [x] Núcleo forense: SHA-256, firmas Ed25519, vault Argon2id y auto-lockdown
- [x] Cadena de custodia con hash-chain y empaquetado `.sae` verificable
- [x] Reportes JSON y PDF
- [x] Tactical SOC (SOAR): ingesta de Suricata, respuesta autónoma y evidencia forense
- [x] Anti-flapping en el firewall del kernel (nftables: caducidad, idempotencia y escalado en reincidentes)
- [x] Gestión de bloqueos desde la interfaz (`soc bloqueos` / `soc desbloquear`)
- [x] `AsyncRuntime` compartido para el CM4
- [x] Radar Wi-Fi renovado (canvas Braille, barrido animado y panel lateral)
- [x] Docker para entornos de prueba
- [x] Roles de operador (admin / operador / observador) con verificación centralizada de permisos
- [x] Recuperación del vault con llave de un solo uso (ya no se pierde la evidencia por perder la passphrase)
- [x] Migración a AES-256-GCM en `core/Security.py`, compatible con archivos cifrados previamente
- [x] Auditoría de dependencias y código en el CI (`pip-audit`, `bandit`), con excepciones que caducan solas
- [x] Batería de pruebas reparada por completo (cientos de pruebas que arrastraban nombres y rutas desactualizadas)

**En progreso**

- [ ] Arranque nativo en la uConsole (reemplazar el login shell con la imagen oficial)

## Uso responsable y licencia

Sentinel-Anubis OS es una herramienta de seguridad **ofensiva y forense**. Úsala únicamente en sistemas y redes propios o con autorización expresa y por escrito. Lee [`LEGAL.md`](LEGAL.md) antes de usarla: describe las condiciones de uso y los límites de responsabilidad del autor.

Distribuido bajo la **Modified MIT License (No Resale)**; consulta el archivo [`LICENSE`](LICENSE).

---

<div align="center">

Construido por [@bernalmariano457-hash](https://github.com/bernalmariano457-hash) · feedback bienvenido, especialmente de quien corra Python en hardware embebido.

</div>
