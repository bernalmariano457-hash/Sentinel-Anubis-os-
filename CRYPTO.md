# CRYPTO.md — Arquitectura de cifrado de Sentinel-Anubis OS

Este documento describe qué protege cada clave del proyecto, qué algoritmo
usa cada subsistema y cómo se deriva cada clave. Está escrito a partir de
leer el código tal como está hoy (post paso 1: migración de `core/Security.py`
a AES-256-GCM) — no es una descripción aspiracional.

Hay **tres subsistemas de cifrado/firma independientes**, cada uno con su
propia clave y su propio propósito. No comparten material criptográfico
entre sí.

---

## 1. `SecurityModule` (`core/Security.py`) — cifrado operativo / botón de pánico

**Para qué sirve:** cifrar en el lugar archivos sensibles del día a día
(`.credentials`, logs de sesión, reportes) cuando se activa el protocolo de
pánico (`StealthModule.activar_panico`) o cuando se llama directamente.

**Clave maestra:**
- Ruta: `core/data/security/anubis_master.key`
- Se genera con `Fernet.generate_key()` → 32 bytes aleatorios (`os.urandom`
  por dentro), codificados en base64 url-safe.
- Permisos `0600` al escribirla (no-Windows).
- Si el archivo no existe, se genera una nueva la primera vez que arranca
  `SecurityModule`. No hay passphrase ni derivación: quien tenga ese
  archivo, tiene la clave. Protegerlo depende por completo de los permisos
  del filesystem (y, si se activa el pánico, de que el propio archivo de
  clave no esté dentro de la lista de archivos que se cifran — no lo está).

**Algoritmo de cifrado (desde el paso 1):**
- **AES-256-GCM** (`cryptography.hazmat.primitives.ciphers.aead.AESGCM`).
- La clave AEAD de 32 bytes se deriva **decodificando en base64** los mismos
  32 bytes de la clave Fernet (`_derivar_aead_key`) — no hay un KDF
  (PBKDF2/Argon2/HKDF) de por medio en este subsistema: es la misma clave
  cruda, reinterpretada para otro algoritmo.
- Nonce: 12 bytes aleatorios (`os.urandom(12)`) generados en cada cifrado.
- AAD (datos autenticados, no cifrados): `b"sentinel-anubis:security:v2"` —
  fija el contexto de uso para que un blob cifrado acá no se pueda reusar en
  otro contexto que use GCM con la misma clave.
- Formato del blob: `_MAGIC (b"\x00SNTL-GCM1") + nonce (12 B) + ciphertext+tag`.
  El byte nulo inicial nunca aparece en un token Fernet (que es texto
  base64 url-safe), así que un blob nuevo nunca se confunde con uno viejo.
- **Compatibilidad hacia atrás:** `descifrar_datos` detecta el prefijo; si
  no está, intenta Fernet (AES-128-CBC + HMAC-SHA256, el esquema de la
  versión anterior). Esto permite que archivos cifrados antes de la
  migración se sigan leyendo sin ningún paso manual.
- **Rotación de clave** (`rotar_clave`): hace backup de la clave vieja en
  `core/data/security/key_backups/anubis_master.key.<timestamp>.bak`,
  genera una clave Fernet nueva, y re-cifra cada archivo de la lista que se
  le pase descifrándolo primero con la clave vieja (que sabe leer tanto
  Fernet legado como el formato GCM nuevo). Así la migración de formato
  sucede sola la próxima vez que rotes la clave, sin tocar archivos a mano.

**Qué protege hoy** (ver `modules/forense/Stealth.py::_ARCHIVOS_SENSIBLES`,
actualizado en el paso 2): `.credentials`, `historial.json`, `events.jsonl`,
`sentinel.log`, `audit.log`, `reportes.txt`, `sentinel_activity.log`.

---

## 2. Vault (`src/sentinel/security/vault.py`) — cifrado con passphrase

**Para qué sirve:** sellar/abrir un directorio completo de trabajo
(`seal`/`unseal`) protegido por una passphrase elegida por el operador, con
recuperación ante pérdida de passphrase.

**Derivación de clave (KEK — key-encryption-key):**
- **Argon2id** (`cryptography.hazmat.primitives.kdf.argon2.Argon2id`), con:
  - `iterations=3`, `lanes=4`, `memory_cost=65536 KiB` (64 MB)
  - `salt`: 16 bytes aleatorios, uno nuevo por cada `setup()` y por cada
    cambio de passphrase (`change_passphrase` genera salt nuevo).
  - Salida: 32 bytes (clave AES-256).
- La passphrase mínima son 16 caracteres (`MIN_PASSPHRASE_LEN`); no hay
  passphrase corta posible en este subsistema (a diferencia del login de
  `core/auth.py`, que acepta 8).

**Clave de datos (DEK — data-encryption-key):**
- 32 bytes aleatorios (`os.urandom(32)`), generados una sola vez en
  `setup()` y **nunca cambian** mientras exista el vault. Es la clave que de
  verdad cifra el contenido.
- Se guarda "envuelta" (wrapped): cifrada con la KEK derivada de la
  passphrase, usando AES-256-GCM, nonce de 12 bytes, AAD
  `b"sentinel-anubis:vault:dek:v1"`. El wrap queda en
  `.sentinel-vault.json` (`VaultMeta`), nunca en claro.
- **Cambiar la passphrase** (`change_passphrase`) solo vuelve a envolver la
  misma DEK con una KEK nueva (salt y passphrase nuevos) — el blob sellado
  no se vuelve a tocar.

**Clave de recuperación (opcional, `create_recovery_key`):**
- 32 bytes aleatorios, generados cuando el operador decide crear una. Se
  muestra **una sola vez** como texto (base32 en grupos de 5, con checksum
  SHA-256 de 2 bytes para detectar errores de tipeo) y nunca se guarda en
  disco.
- La misma DEK se envuelve una segunda vez con esta clave (AES-256-GCM,
  AAD `b"sentinel-anubis:vault:recovery:v1"`), en un slot aparte de
  `VaultMeta`. Perder la passphrase es recuperable con esta clave sin tocar
  el blob sellado; crear una recovery key nueva invalida la anterior.

**Cifrado del contenido (`seal`/`unseal`):**
- Los archivos incluidos (`include`, validado para que ninguna ruta se
  escape del workspace con `..` o rutas absolutas) se empaquetan en un
  `.tar.gz` en memoria.
- Ese tarball se cifra completo con **AES-256-GCM** usando la DEK, nonce de
  12 bytes, AAD `b"sentinel-anubis:vault:blob:v1"`.
- Resultado: `.sentinel-vault.bin` = `nonce + ciphertext+tag`.
- Escritura atómica (`_atomic_write`: escribe a `.tmp` con permisos `0600`,
  `fsync`, luego `os.replace`) tanto para el blob como para `VaultMeta`, así
  que una caída a mitad de escritura no deja el vault en un estado a medias.

**Qué protege:** lo que el operador decida incluir al llamar `seal()` — es
de propósito general, no una lista fija como la del botón de pánico.

---

## 3. Identidad de operador y cadena de custodia (`src/sentinel/integrity/keys.py`
   + `signing.py`) — firma, no cifrado

**Para qué sirve:** firmar evidencia, manifiestos y entradas de la cadena de
custodia para que se pueda verificar después quién las generó y que no se
alteraron.

**Algoritmo:** **Ed25519** (firma de curva elíptica, no cifrado — no oculta
el contenido, solo lo autentica).
- Clave privada: 32 bytes, generados con `Ed25519PrivateKey.generate()`.
  **No se guarda en ningún archivo del repo ni del workspace**: vive en el
  *keyring* del sistema operativo (Secret Service en Linux, Keychain en
  macOS, Credential Locker en Windows), bajo el servicio
  `sentinel-anubis` y usuario `ed25519-private:<operator_id>`.
  - Si el backend de `keyring` resuelve a `keyrings.alt` (que guarda en
    texto plano), el código emite un `RuntimeWarning` explícito — vale la
    pena no ignorar ese warning en producción.
- Clave pública: se guarda en claro (es pública) en el archivo de identidad
  del operador (`OperatorIdentity`, JSON con `operator_id`, `display_name`,
  `pubkey`, `pubkey_fingerprint`, `created_at`).
- *Fingerprint*: `"SHA256:" + sha256(pubkey_raw).hexdigest()`.
- Exportar/importar la clave privada fuera del keyring (`export_private_encrypted`
  / `import_private_encrypted`) la envuelve en PEM PKCS8 cifrado con una
  contraseña (`cryptography`'s `BestAvailableEncryption`, que internamente
  usa AES con una derivación basada en la contraseña) — es el único momento
  en que la privada toca disco, y siempre cifrada.
- Cada firma (`sign_bytes`, usado por manifiestos y entradas de custodia) se
  calcula sobre un *domain separator* fijo (p. ej.
  `b"sentinel-anubis:custody-entry:v1:"`) concatenado con los datos: así una
  firma válida para un tipo de objeto no se puede reutilizar como si fuera
  de otro tipo.
- **Rotación** (`KeyManager.rotate`): genera un par nuevo y guarda
  `rotated_from=<operator_id viejo>`, dejando el historial de rotación en la
  identidad misma, no en un archivo aparte.

**Hash chain** (`modules/integrity/hash_chain.py`): cadena de bloques tipo
blockchain simple para verificar integridad de evidencia — cada bloque
incluye el hash del archivo (SHA-256 por defecto, configurable) y el hash
del bloque anterior (`GENESIS_HASH = "0"*64` para el primero). No usa clave
ni cifra nada: es solo encadenamiento de hashes, la protección contra
alteración viene de que cambiar un bloque rompe el hash de todos los
siguientes. La integridad de *esa* cadena depende de dónde y cómo se
custodie el archivo del chain — no evita que alguien reescriba el archivo
completo si tiene acceso de escritura.

---

## Resumen — qué clave protege qué

| Subsistema | Algoritmo | Clave | Dónde vive la clave | Protege |
|---|---|---|---|---|
| `SecurityModule` | AES-256-GCM (+ lectura Fernet legado) | 32 B random, sin KDF | `core/data/security/anubis_master.key` (disco, 0600) | `.credentials`, logs de sesión/auditoría, reportes |
| Vault | AES-256-GCM, DEK envuelta con KEK | DEK: 32 B random · KEK: Argon2id(passphrase) | DEK envuelta en `.sentinel-vault.json`; passphrase en la cabeza del operador | el contenido que el operador decida sellar |
| Vault (recovery) | AES-256-GCM | 32 B random, mostrada una vez | en ningún lado (solo la ve el operador al crearla) | la DEK del vault, como vía alterna a la passphrase |
| Custodia (Ed25519) | Ed25519 (firma, no cifra) | 32 B random | keyring del SO (nunca en archivo, salvo export cifrado) | autenticidad de manifiestos y entradas de custodia |
| Hash chain | SHA-256 (hash, no clave) | — | — | integridad encadenada de la evidencia registrada |

---

## Huecos conocidos (no resueltos en este documento, para que no se pierdan)

- `SecurityModule` no deriva su clave AEAD con un KDF — reutiliza los bytes
  de la clave Fernet tal cual. Esto es intencional por compatibilidad hacia
  atrás con lo que ya hay cifrado, pero significa que si algún día se
  filtra `anubis_master.key`, se compromete tanto el Fernet legado como el
  AES-GCM nuevo a la vez (es la misma clave).
- La clave de `anubis_master.key` no está protegida por passphrase — solo
  por permisos de archivo (0600). El Vault sí lo está. Si quieres que el
  botón de pánico dependa de algo que el atacante no tenga aunque tenga el
  disco, ese archivo necesitaría pasar por un esquema tipo Vault (KEK
  derivada de passphrase) en vez de vivir en claro en disco.
