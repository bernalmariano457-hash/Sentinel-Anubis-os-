import serial
import time
import logging

logger = logging.getLogger(__name__)

class ESP32Jammer:
    def __init__(self, port: str = "/dev/ttyUSB0", baudrate: int = 115200):
        self.port = port
        self.baudrate = baudrate

    def disparar(self, duracion_seg: int = 5) -> bool:
        try:
            logger.info(f"Conectando con hardware externo en {self.port}...")
            
            # Abrimos el puerto desactivando el control de flujo y los pines DTR/RTS
            esp = serial.Serial(
                port=self.port, 
                baudrate=self.baudrate, 
                timeout=2,
                dsrdtr=False,  # Evita el reinicio por DTR
                rtscts=False   # Evita el reinicio por RTS
            )
            
            # Nos aseguramos de que los pines estén bajos antes de enviar datos
            esp.dtr = False
            esp.rts = False
            
            time.sleep(1.5) # Le damos un respiro a la ESP32 para que se estabilice
            esp.reset_input_buffer() # Limpiamos cualquier basura del buffer
            
            logger.info("Enviando comando START a la ESP32...")
            esp.write(b"START\n")
            
            respuesta = esp.readline().decode('utf-8').strip()
            
            if respuesta == "JAMMING_ON":
                logger.info("Hardware externo confirmó inicio de ataque.")
                time.sleep(duracion_seg)
                esp.close()
                return True
            else:
                logger.warning(f"Respuesta inesperada de ESP32: {respuesta}")
                esp.close()
                return False
                
        except serial.SerialException as e:
            logger.error(f"Error de conexión con ESP32: {e}")
            return False
        except Exception as e:
            logger.error(f"Error inesperado en puente ESP32: {e}")
            return False