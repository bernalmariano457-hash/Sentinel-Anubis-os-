import serial
import time
import sys


def probar_esp32(puerto="/dev/ttyUSB0"):
    print(f"🔌 Conectando al ESP32 en {puerto}...")

    try:
        esp = serial.Serial(
            port=puerto,
            baudrate=115200,
            timeout=2,
            dsrdtr=False,
            rtscts=False
        )

        esp.dtr = False
        esp.rts = False

        print("⏳ Esperando 3 segundos a que la ESP32 arranque...")
        time.sleep(3)

        esp.reset_input_buffer()

        print("🚀 Enviando comando 'START'...")
        esp.write(b'START\n')

        print("👂 Escuchando respuesta (esperando JAMMING_OFF)...")
        inicio = time.time()
        exito = False

        while time.time() - inicio < 8:
            if esp.in_waiting > 0:
                linea = esp.readline().decode('utf-8', errors='ignore').strip()
                if linea:
                    print(f"📥 Recibido: {linea}")

                if "JAMMING_OFF" in linea or "JAMMING_ON" in linea:
                    exito = True
                    break

        esp.close()

        if exito:
            print(
                "\n✅ ¡PRUEBA EXITOSA! La comunicación con el ESP32 funciona perfectamente.")
        else:
            print("\n❌ ERROR: El ESP32 no respondió con JAMMING_OFF.")
            print("   Causas posibles:")
            print("   - El Monitor Serie del Arduino IDE está abierto en la PC.")
            print("   - El código del Jammer no está cargado en la ESP32.")
            print(
                "   - Falta el capacitor de 10uF y la ESP32 se reinicia por falta de energía.")

    except serial.SerialException as e:
        print(f"\n❌ Error de conexión: {e}")
        print("   Verifica que el ESP32 esté conectado y que el puerto sea el correcto.")
    except KeyboardInterrupt:
        print("\nPrueba cancelada por el usuario.")
        sys.exit(0)


if __name__ == "__main__":
    puerto_a_usar = sys.argv[1] if len(sys.argv) > 1 else "/dev/ttyUSB0"
    probar_esp32(puerto_a_usar)
