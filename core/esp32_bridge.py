# core/esp32_bridge.py
from __future__ import annotations
import serial
import time
import logging

logger = logging.getLogger(__name__)

class ESP32Jammer:
    def __init__(self, port: str = "/dev/ttyUSB0", baudrate: int = 115200):
        self.port = port
        self.baudrate = baudrate

    def disparar(self, duracion_seg: int = 5) -> bool:
        """Envía la orden de jamming a la ESP32 por USB."""
        try:
            logger.info(f"Conectando con hardware externo en {self.port}...")
            
            # Abre el puerto serie
            with serial.Serial(self.port, self.baudrate, timeout=2) as esp:
                time.sleep(2) # Espera crítica para que la ESP32 estabilice el USB
                esp.reset_input_buffer() # Limpia mensajes viejos
                
                # Envía la orden
                esp.write(b"START\n")
                logger.info("Orden START enviada a la ESP32.")
                
                # Lee la confirmación de la ESP32
                respuesta = esp.readline().decode('utf-8').strip()
                
                if respuesta == "JAMMING_ON":
                    logger.info("Hardware externo confirmó inicio de ataque.")
                    time.sleep(duracion_seg) # Espera a que termine el ciclo en C++
                    return True
                else:
                    logger.warning(f"Respuesta inesperada de ESP32: {respuesta}")
                    return False
                    
        except serial.SerialException as e:
            logger.error(f"Error de conexión con ESP32: {e}")
            return False
        except Exception as e:
            logger.error(f"Error inesperado en puente ESP32: {e}")
            return False