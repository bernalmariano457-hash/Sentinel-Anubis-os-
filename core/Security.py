from __future__ import annotations

import base64
import logging
import os
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

log = logging.getLogger("sentinel.security")

_HERE = Path(__file__).resolve().parent
_KEY_DIR = _HERE / "data" / "security"
_KEY_FILE = _KEY_DIR / "anubis_master.key"
_BACKUP_DIR = _KEY_DIR / "key_backups"

# Cualquier blob cifrado con el esquema nuevo empieza con este prefijo. Un
# byte nulo no puede aparecer en un token de Fernet (que siempre es texto
# base64 url-safe), así que no hay forma de confundir un blob viejo con uno
# nuevo: el formato se detecta solo, sin necesidad de migrar archivos ni la
# clave maestra en el disco.
_MAGIC = b"\x00SNTL-GCM1"
_NONCE_LEN = 12
_AAD = b"sentinel-anubis:security:v2"


class SecurityError(Exception):
    """Fallo al cifrar/descifrar: clave incorrecta o datos corruptos/alterados."""


class SecurityModule:
    def __init__(self, sentinel):
        self.sentinel = sentinel
        self._fernet: Fernet | None = None
        self._aead_key: bytes | None = None
        self._inicializar_clave()

    def _inicializar_clave(self) -> None:
        _KEY_DIR.mkdir(parents=True, exist_ok=True)
        _BACKUP_DIR.mkdir(parents=True, exist_ok=True)

        if _KEY_FILE.exists():
            self._cargar_clave(_KEY_FILE)
        else:
            self._generar_clave()

    @staticmethod
    def _derivar_aead_key(clave_fernet: bytes) -> bytes:
        # La clave de Fernet es, por dentro, 32 bytes: 16 de firma HMAC +
        # 16 de cifrado AES-128. Reusar esos bytes tal cual como clave de
        # AES-256-GCM mezclaría material de dos algoritmos distintos bajo
        # el mismo secreto. En vez de eso, se deriva una clave NUEVA e
        # independiente con HKDF-SHA256, usando una etiqueta de contexto
        # propia — así un mismo archivo de clave sigue sirviendo para los
        # dos esquemas, pero cada uno tiene su propio secreto derivado.
        secreto = base64.urlsafe_b64decode(clave_fernet)
        return HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"sentinel-anubis:security:aes-gcm-v1",
        ).derive(secreto)

    def _generar_clave(self) -> None:
        clave = Fernet.generate_key()
        try:
            _KEY_FILE.write_bytes(clave)
            self._aplicar_permisos(_KEY_FILE)
            log.info(f"Nueva clave maestra generada: {_KEY_FILE}")
        except OSError as e:
            log.error(f"No se pudo guardar la clave maestra: {e}")
            raise RuntimeError(
                "Error crítico: no se puede guardar la clave de cifrado.") from e
        self._fernet = Fernet(clave)
        self._aead_key = self._derivar_aead_key(clave)

    def _cargar_clave(self, ruta: Path) -> None:
        try:
            clave = ruta.read_bytes()
            self._fernet = Fernet(clave)
            self._aead_key = self._derivar_aead_key(clave)
        except (OSError, ValueError) as e:
            log.error(f"No se pudo cargar la clave desde {ruta}: {e}")
            raise RuntimeError(
                f"Clave de cifrado inválida o inaccesible: {ruta}") from e

    @staticmethod
    def _aplicar_permisos(ruta: Path) -> None:
        if sys.platform != "win32":
            try:
                ruta.chmod(0o600)
            except OSError as e:
                log.warning(
                    f"No se pudieron establecer permisos en {ruta}: {e}")

    def encriptar_archivo(self, ruta: str | Path) -> bool:
        archivo = Path(ruta)
        if not archivo.is_file():
            log.warning(f"Archivo no encontrado para cifrar: {archivo}")
            return False
        try:
            datos = archivo.read_bytes()
            archivo.write_bytes(self.cifrar_datos(datos))
            log.info(f"Archivo cifrado: {archivo}")
            return True
        except OSError as e:
            log.error(f"Error de E/S al cifrar {archivo}: {e}")
            return False
        except Exception as e:
            log.error(f"Error inesperado al cifrar {archivo}: {e}")
            return False

    def desencriptar_archivo(self, ruta: str | Path) -> bool:
        archivo = Path(ruta)
        if not archivo.exists():
            log.warning(f"Archivo no encontrado para descifrar: {archivo}")
            return False
        try:
            datos = archivo.read_bytes()
            archivo.write_bytes(self.descifrar_datos(datos))
            log.info(f"Archivo descifrado: {archivo}")
            return True
        except SecurityError:
            log.error(
                f"Token inválido al descifrar {archivo}. "
                "Puede estar corrupto o cifrado con otra clave."
            )
            return False
        except OSError as e:
            log.error(f"Error de E/S al descifrar {archivo}: {e}")
            return False

    def cifrar_datos(self, datos: bytes) -> bytes:
        """Cifra con AES-256-GCM (esquema nuevo). Todo lo cifrado a partir de
        ahora queda en este formato; solo se usa Fernet para poder seguir
        leyendo datos cifrados con versiones anteriores de Anubis OS."""
        nonce = os.urandom(_NONCE_LEN)
        ciphertext = AESGCM(self._aead_key).encrypt(nonce, datos, _AAD)
        return _MAGIC + nonce + ciphertext

    def descifrar_datos(self, datos_cifrados: bytes) -> bytes:
        """Descifra datos en el formato nuevo (AES-256-GCM) o, si se trata de
        datos cifrados con una versión anterior de Anubis OS, en el formato
        viejo (Fernet) — detectado automáticamente, sin pedir nada al que
        llama."""
        if datos_cifrados.startswith(_MAGIC):
            resto = datos_cifrados[len(_MAGIC):]
            nonce, ciphertext = resto[:_NONCE_LEN], resto[_NONCE_LEN:]
            try:
                return AESGCM(self._aead_key).decrypt(nonce, ciphertext, _AAD)
            except InvalidTag as e:
                raise SecurityError(
                    "No se pudo descifrar: clave incorrecta o datos alterados."
                ) from e

        try:
            return self._fernet.decrypt(datos_cifrados)
        except InvalidToken as e:
            raise SecurityError(
                "No se pudo descifrar: clave incorrecta o datos alterados."
            ) from e

    def rotar_clave(self, archivos_cifrados: list[str | Path] | None = None) -> bool:
        log.info("Iniciando rotación de clave maestra...")

        timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")
        backup_path = _BACKUP_DIR / f"anubis_master.key.{timestamp}.bak"
        try:
            shutil.copy2(_KEY_FILE, backup_path)
            self._aplicar_permisos(backup_path)
            log.info(f"Backup de clave anterior: {backup_path}")
        except OSError as e:
            log.error(f"No se pudo hacer backup de la clave: {e}")
            return False

        # Se re-cifra con la clave vieja (que sabe leer tanto formato nuevo
        # como legado) antes de reemplazarla por la nueva.
        fernet_antigua = self._fernet
        aead_antigua = self._aead_key

        def _descifrar_con_clave_antigua(datos: bytes) -> bytes:
            if datos.startswith(_MAGIC):
                resto = datos[len(_MAGIC):]
                nonce, ciphertext = resto[:_NONCE_LEN], resto[_NONCE_LEN:]
                return AESGCM(aead_antigua).decrypt(nonce, ciphertext, _AAD)
            return fernet_antigua.decrypt(datos)

        try:
            nueva_clave = Fernet.generate_key()
            _KEY_FILE.write_bytes(nueva_clave)
            self._aplicar_permisos(_KEY_FILE)
        except OSError as e:
            log.error(f"No se pudo escribir la nueva clave: {e}")
            return False

        self._fernet = Fernet(nueva_clave)
        self._aead_key = self._derivar_aead_key(nueva_clave)

        if archivos_cifrados:
            errores = 0
            for ruta in archivos_cifrados:
                archivo = Path(ruta)
                if not archivo.exists():
                    log.warning(
                        f"Archivo no encontrado durante rotación: {archivo}")
                    continue
                try:
                    datos_planos = _descifrar_con_clave_antigua(
                        archivo.read_bytes())
                    archivo.write_bytes(self.cifrar_datos(datos_planos))
                    log.info(f"Re-cifrado con nueva clave: {archivo}")
                except (InvalidToken, InvalidTag):
                    log.error(
                        f"No se pudo descifrar {archivo} con la clave anterior.")
                    errores += 1
                except OSError as e:
                    log.error(f"Error de E/S al re-cifrar {archivo}: {e}")
                    errores += 1

            if errores:
                log.warning(f"Rotación completada con {errores} error(es).")

        log.info("Rotación de clave completada.")
        return True

    def estado(self) -> dict:
        return {
            "clave_cargada": self._fernet is not None and self._aead_key is not None,
            "esquema":       "AES-256-GCM (+ lectura de Fernet legado)",
            "ruta_clave":    str(_KEY_FILE),
            "clave_existe":  _KEY_FILE.exists(),
            "backups":       len(list(_BACKUP_DIR.glob("*.bak"))),
        }
