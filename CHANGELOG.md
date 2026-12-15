# Changelog

Todos los cambios notables de este proyecto se documentan aquí.

El formato sigue [Keep a Changelog](https://keepachangelog.com/es-ES/1.1.0/) y el
versionado, [SemVer](https://semver.org/lang/es/). Este archivo empieza a llevarse
a partir de la versión 2.4.0; el historial anterior puede consultarse con
`git log`.

## [Sin publicar]

### Added

- Multi-operador con roles (`core/roles.py`): cada operador tiene su propia
  contraseña y un rol (`admin`, `operador`, `observador`). Las acciones
  sensibles piden un permiso: `soc stop` y `soc desbloquear` y
  `plugins confiar/revocar` solo para `admin`; `soc start` y las herramientas
  ofensivas también para `operador`; `observador` es solo lectura. Nuevo
  comando `operador` (`lista`, `yo`, `passwd`, `add`, `rol`, `quitar`,
  `desactivar`, `activar`, `reset`); los cambios de acceso piden de nuevo la
  contraseña de quien los hace y nunca dejan el sistema sin administrador.
  Cinco fallos de clave bloquean al operador 5 minutos. Sin `operators.json`
  todo funciona como antes (un solo operador `admin`). En modo no interactivo
  el operador sale de `SENTINEL_OPERATOR`; si falta, queda como observador.
  Es separación a nivel de aplicación, no aísla a usuarios del mismo usuario
  de SO (ver docstring de `core/roles.py`).

### Security

- CI: nuevo job `security` (también cada lunes y a demanda) con **pip-audit**
  sobre todo lo que declara `pyproject.toml` (base + extras, vía
  `python -m tools.security_audit`) y **bandit** (falla con hallazgos MEDIUM o
  superiores). Excepciones solo en `security/audit-ignores.txt`, con fecha de
  caducidad y motivo. Local: `make audit`.
- `cryptography` sube a `>=50,<52` y `Pillow` a `>=13,<14`: las versiones
  permitidas hasta ahora (45.x y 11.x) tenían 89 vulnerabilidades conocidas
  cuyo parche quedaba fuera del rango.
- `pymetasploit3` (extra `audit`) tiene CVE-2026-5463 sin parche: se acepta
  hasta 2027-03-07 y `ejecutar_modulo_msf` rechaza opciones con caracteres de
  control.
- `rf_demod`: `tempfile.mktemp` → `mkstemp`. MD5 usado solo para nombres
  marcado `usedforsecurity=False`.

### Changed

- Un plugin nuevo o modificado ya no pregunta por su aprobación durante el
  arranque (antes del login): se omite y un `admin` lo aprueba después con
  `plugins confiar <archivo>`.

- Control de confianza para plugins de terceros: un plugin nuevo o modificado
  (identificado por su hash SHA-256) pide confirmación explícita antes de
  ejecutarse; sin terminal interactiva se rechaza por defecto. Nuevos
  comandos `plugins confiar <archivo>` y `plugins revocar <archivo>`.
  Los plugins que ya existían antes de este control se heredan como
  confiables al activarlo por primera vez, para no romper instalaciones ya
  en marcha.

### Fixed

- `make test`, `make test-cov`, `make test-all` y el job `test` del CI
  apuntaban a archivos de pruebas que ya no existen
  (`test_sentinel.py`, `tools/test_sentinel.py`, `tools/test_rfscanner.py`);
  las pruebas se movieron a `tests/` hace tiempo y esas rutas nunca se
  actualizaron. `make test-hardware` tenía el mismo problema con
  `tools/test_rfscanner.py` → `tests/test_rfscanner.py`.
- El workflow de CI (`.github/workflows/ci.yml`) solo se disparaba en
  `main`/`develop`; el repositorio usa `master`, así que nunca se había
  ejecutado en la rama real.

### Security

- La evidencia del SOC táctico (`snapshot_sistema.procesos`, salida de
  `ps aux`) ahora redacta valores que lucen como contraseñas o tokens en la
  línea de comandos de otros procesos (`--password=`, `-p` de `mysql`,
  `Authorization: Bearer`, `usuario:clave@` en URLs, variables de entorno
  `*_SECRET`/`*_TOKEN`) antes de firmarla y sellarla en la cadena de
  custodia.

### Known issues

- `tests/test_bootscreen.py` no se puede importar (`_ARTE_ANUBIS_FILAS` y
  otros símbolos privados que probaba ya no existen en
  `core/bootscreen.py`); de momento el CI lo excluye explícitamente
  (`--ignore`) para que el resto de la batería sí corra.
- Una vez que el CI corre en la rama correcta, sigue en rojo por un número
  importante de pruebas en `tests/test_sentinel.py` y `tests/test_rfscanner.py`
  que no coinciden con el código actual (nombres de atributos privados
  renombrados, un import sin el prefijo del paquete, parámetros de
  `DspConfig` renombrados). Son fallas preexistentes, confirmadas también
  sobre una copia sin ningún cambio de esta serie de parches; arreglarlas es
  un trabajo aparte, pendiente de priorizar.

### [2.5.0] - 2026-12-14

### Added

- **Tactical SOC (SOAR):** ingesta de `eve.json` de Suricata tipo `tail -F`
  (sin reprocesar el historial al arrancar, sin perder líneas escritas a
  medias, detecta rotación del log), motor de alertas resistente a eventos
  mal formados, y respuesta autónoma que bloquea al atacante.
- **Firewall del kernel con anti-flapping** (`core/kernel_firewall.py`):
  bloqueos en nftables con caducidad, idempotentes y con duración creciente
  en reincidentes (5 min → 15 min → 45 min, hasta 24 h). IP protegidas
  (propias, gateway, DNS, sesión SSH activa) aplicadas también en el kernel.
- Comandos `soc bloqueos` y `soc desbloquear <ip> [--todo]` para gestionar
  los bloqueos sin salir a `nft` a mano; `soc status` ahora muestra
  contadores (alertas, respondidas, protegidas, en cooldown, errores) y
  si el SOC se detuvo por un error, lo dice.
- Radar Wi-Fi renovado (`modules/network/RadarSentinel.py`): círculo
  dibujado con caracteres Braille, barrido animado con estela, los
  dispositivos brillan al pasar el barrido, panel lateral con la lista
  ordenada por señal. El comando `radar` ya no parpadea (usa `Live`) y se
  puede salir con `q` / `Esc` / `Enter` sin apagar todo el sistema.
- Deduplicación de dispositivos BLE por MAC en `modules/network/bt_module.py`
  (antes la tabla mostraba decenas de filas repetidas del mismo dispositivo).

# - Sigma Rule Engine (core/sigma_engine.py)
# - Timesketch Exporter (core/dfir_exporter.py)
# - Fuzzing tests (tests/test_fuzzing.py)
# - prompt_toolkit TUI (core/tactical_shell.py)

### Fixed

- `core/ModuleRegistry.py` importaba una función inexistente de
  `PluginSystem`, lo que impedía que el sistema de plugins arrancara.
- `RFScanner.py` seguía usando los nombres de API en español
  (`escanear_frecuencia`, `configurar_ganancia`…) mientras `rf_module.py`
  llamaba a los nuevos nombres en inglés; se agregaron alias para que ambas
  formas funcionen.
- `dsp.py`: `cfar_guard`/`cfar_ref` no coincidían con los nombres reales de
  configuración (`cfar_guard_bins`/`cfar_reference_bins`).
- Import roto de `adsb_decoder` en `adsb_monitor.py`.
- `AsyncRuntime`: una tarea que terminaba con una excepción moría en
  silencio; ahora queda registrada (`error_de(nombre)`) y `detener()` ya no
  vuelve a lanzar esa excepción.
  
# - CI workflow now triggers on master
# - Added no_regressions guard

### Security

- Las IP protegidas del SOC se normalizan antes de compararse
  (`::1` vs `0:0:0:0:0:0:0:1`, `::ffff:10.0.0.1` vs `10.0.0.1`), para que un
  atacante no pueda evitar la protección escribiendo la misma IP distinto.
- Un `src_ip` que no es una IP válida (incluyendo números JSON crudos) se
  descarta en vez de bloquearse.

## Versiones anteriores

El trabajo previo a esta fecha (autenticación bcrypt, núcleo forense con
firmas Ed25519 y cadena de custodia, motor RF con `MockSDR`, gestión
térmica, etc.) no se reconstruye aquí para no describirlo de memoria;
consulta `git log` o el [`README`](README.md#roadmap) para ese historial.
