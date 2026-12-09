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
            
            esp = serial.Serial(
                port=self.port,
                baudrate=self.baudrate,
                timeout=2,
                dsrdtr=False,
                rtscts=False
            )
            
            esp.dtr = False
            esp.rts = False
            
            time.sleep(3)
            esp.reset_input_buffer()
            
            logger.info("Enviando comando START a la ESP32...")
            esp.write(b'START\n')
            
            inicio = time.time()
            exito = False
            
            while time.time() - inicio < (duracion_seg + 4):
                if esp.in_waiting > 0:
                    linea = esp.readline().decode('utf-8', errors='ignore').strip()
                    
                    if "JAMMING_ON" in linea:
                        logger.info("Hardware externo confirmó inicio de ataque.")
                        
                    if "JAMMING_OFF" in linea:
                        exito = True
                        break
                        
            esp.close()
            
            if exito:
                return True
            else:
                logger.warning("El ESP32 no confirmó el fin del ataque (JAMMING_OFF).")
                return False
                
        except serial.SerialException as e:
            logger.error(f"Error de conexión con ESP32: {e}")
            return False
        except Exception as e:
            logger.error(f"Error inesperado en puente ESP32: {e}")
            return False