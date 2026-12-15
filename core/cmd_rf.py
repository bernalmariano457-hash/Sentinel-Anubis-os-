from __future__ import annotations

from pathlib import Path

from core._base import _DomainBase
from core.evidence_bridge import register_evidence
from core.validators import Validador


class RFCommands(_DomainBase):

    def rfscan(self):
        if not self._modulo_ok("rf"):
            return
        freq = Validador.pedir_frecuencia(self.console)
        if freq is not None:
            duracion = Validador.pedir_segundos(
                self.console, "[?] Duración (segundos)", 1, 300, 10
            )
            self.s.rf.escanear_frecuencia(freq, duracion)

    def rfmenu(self):
        if not self._modulo_ok("rf"):
            return
        self.s.rf.menu()

    def rfbarrido(self):
        if not self._modulo_ok("rf"):
            return
        ini = Validador.pedir_frecuencia(self.console, "[?] Frecuencia inicial (MHz)")
        fin = Validador.pedir_frecuencia(self.console, "[?] Frecuencia final (MHz)")
        if ini is None or fin is None or ini >= fin:
            self.console.print("[red][!] Rango de frecuencias inválido.[/red]")
            return
        paso_s = self.console.input(
            "\n[bold cyan][?] Paso MHz [1.0]: [/bold cyan]"
        ).strip()
        try:
            paso = float(paso_s) if paso_s else 1.0
        except ValueError:
            paso = 1.0
        self.s.rf.barrido_espectro(ini, fin, paso)

    def rfbandas(self):
        if not self._modulo_ok("rf"):
            return
        self.s.rf.escaneo_bandas_conocidas()

    def rfdb(self):
        if not self._modulo_ok("rf"):
            return
        self.s.rf.db_consultar()

    def rfstats(self):
        if not self._modulo_ok("rf"):
            return
        self.s.rf.db_estadisticas()

    def rfestado(self):
        if not self._modulo_ok("rf"):
            return
        self.s.rf.estado()

    def radio(self):
        if not self._modulo_ok("rf"):
            return
        freq = Validador.pedir_frecuencia(self.console, "[?] Frecuencia (MHz)")
        if freq is None:
            return
        self.console.print(
            "\n[bold cyan][?] Modo de demodulación:[/bold cyan]\n"
            "  [1] WFM — Radio FM comercial (87-108 MHz)\n"
            "  [2] NFM — PMR, repetidores, emergencias\n"
            "  [3] AM  — Aviación ATC, AM broadcast\n"
            "  [4] USB — HF amateur, aeronáutico HF\n"
            "  [5] LSB — HF amateur banda baja\n"
        )
        modos = {"1": "wfm", "2": "nfm", "3": "am", "4": "usb", "5": "lsb"}
        opt = self.console.input("[bold cyan] > [/bold cyan]").strip()
        modo = modos.get(opt, "wfm")
        duracion = Validador.pedir_segundos(
            self.console, "[?] Duración (segundos)", 5, 300, 30
        )
        guardar = (
            self.console.input(
                "\n[bold cyan][?] ¿Guardar audio WAV? (s/N): [/bold cyan]"
            )
            .strip()
            .lower()
            == "s"
        )

        self.console.print(
            f"\n[bold green][RF] Sintonizando {freq:.3f} MHz · "
            f"Modo: {modo.upper()} · {duracion}s[/bold green]\n"
            "[dim]Ctrl+C para detener[/dim]\n"
        )
        try:
            import time
            from datetime import datetime

            import numpy as np

            from modules.rf.rf_config import DemodConfig
            from modules.rf.rf_demod import Demodulator

            sample_rate = getattr(self.s.rf, "sample_rate", 2_048_000)
            cfg = DemodConfig(mode=modo, audio_rate=48000, volume=0.85)
            demod = Demodulator(cfg, sample_rate=sample_rate)
            audio_total = []
            inicio = time.time()

            scanner = getattr(self.s.rf, "_scanner", None)
            if scanner is None:
                self.console.print(
                    "[red][!] RFScanner no disponible en el módulo RF.[/red]"
                )
                return

            while (time.time() - inicio) < duracion:
                muestras = scanner._capture_iq(freq * 1e6)
                if muestras is None:
                    break
                audio = demod.demodulate(muestras)
                if audio is not None:
                    demod.play(audio)
                    if guardar:
                        audio_total.append(audio.copy())

            if guardar and audio_total:
                ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
                dest = Path("data/evidence") / f"audio_{freq:.3f}MHz_{modo}_{ts}.wav"
                dest.parent.mkdir(parents=True, exist_ok=True)
                demod.save_wav(np.concatenate(audio_total), str(dest))

                try:
                    final_dir = register_evidence(
                        workspace=self.s.workspace,
                        operator_id=self.s.operator_id,
                        artifact_path=dest,
                        artifact_type="audio_wav",
                        details={
                            "freq_mhz": freq,
                            "mode": modo,
                            "duration_s": duracion,
                        },
                    )
                    self.console.print(
                        "[green][+] Audio guardado y registrado en custodia.[/green]"
                    )
                    self.console.print(f"[dim]    Ubicación: {final_dir}[/dim]")
                except Exception as e:
                    self.console.print(
                        f"[bold red][!] ERROR FORENSE: El audio se guardó pero no se pudo firmar: {e}[/bold red]"
                    )

            demod.stop_audio()
        except KeyboardInterrupt:
            self.console.print("\n[yellow][!] Demodulación detenida.[/yellow]")
        except ImportError as e:
            self.console.print(f"[red][!] Dependencia faltante: {e}[/red]")
            self.console.print(
                "[dim]Instala: pip install scipy sounddevice --break-system-packages[/dim]"
            )
        except Exception as e:
            self.console.print(f"[red][!] Error: {e}[/red]")

    def rfgrabar(self):
        if not self._modulo_ok("rf"):
            return
        freq = Validador.pedir_frecuencia(self.console, "[?] Frecuencia a grabar (MHz)")
        if freq is None:
            return
        duracion = Validador.pedir_segundos(
            self.console, "[?] Duración (segundos)", 5, 300, 10
        )
        try:
            from modules.rf.rf_recorder import RFRecorder

            rec = RFRecorder(self.s)

            result_path = rec.grabar(freq_mhz=freq, duracion_seg=duracion)

            if result_path and Path(result_path).exists():
                try:
                    final_dir = register_evidence(
                        workspace=self.s.workspace,
                        operator_id=self.s.operator_id,
                        artifact_path=Path(result_path),
                        artifact_type="iq_raw",
                        details={"freq_mhz": freq, "duration_s": duracion},
                    )
                    self.console.print(
                        "[green][+] Grabación IQ registrada en custodia.[/green]"
                    )
                    self.console.print(f"[dim]    Ubicación: {final_dir}[/dim]")
                except Exception as e:
                    self.console.print(
                        f"[bold red][!] ERROR FORENSE: La grabación existe pero no se pudo firmar: {e}[/bold red]"
                    )

        except ImportError:
            self.console.print("[red][!] rf_recorder.py no encontrado.[/red]")

    def rfplay(self):
        try:
            from modules.rf.rf_recorder import RFRecorder

            rec = RFRecorder(self.s)
            rec.listar()
            archivo = self.console.input(
                "\n[bold cyan][?] Nombre del archivo: [/bold cyan]"
            ).strip()
            if not archivo:
                return
            self.console.print(
                "[bold cyan][?] Modo:[/bold cyan] [1]WFM [2]NFM [3]AM [4]USB [5]LSB"
            )
            modos = {"1": "wfm", "2": "nfm", "3": "am", "4": "usb", "5": "lsb"}
            modo = modos.get(
                self.console.input("[bold cyan] > [/bold cyan]").strip(), "wfm"
            )
            rec.reproducir(archivo, modo=modo)
        except ImportError:
            self.console.print("[red][!] rf_recorder.py no encontrado.[/red]")

    def noaa(self):
        try:
            from modules.rf.NOAADecoder import NOAADecoder

            NOAADecoder(self.s).menu()
        except ImportError as e:
            self.console.print(f"[red][!] Dependencia faltante: {e}[/red]")
            self.console.print(
                "[dim]Instala: pip install scipy Pillow --break-system-packages\n"
                "Opcional (mejor calidad): pip install apt3 --break-system-packages[/dim]"
            )
        except Exception as e:
            self.console.print(f"[red][!] Error NOAA: {e}[/red]")

    def adsb(self):
        try:
            from modules.rf.adsb_decoder import ADSBDecoder

            duracion_s = self.console.input(
                "\n[bold cyan][?] Duración segundos (Enter = indefinido): [/bold cyan]"
            ).strip()
            duracion = int(duracion_s) if duracion_s.isdigit() else None
            ADSBDecoder(self.s).iniciar(duracion_seg=duracion)
        except ImportError:
            monitor = getattr(self.s, "adsb", None)
            if monitor is not None:
                self.console.print(
                    "[dim][ADS-B] adsb_decoder no disponible — "
                    "iniciando AircraftMonitor (pyModeS)[/dim]"
                )
                monitor.menu()
            else:
                self.console.print(
                    "[red][!] Ningún backend ADS-B disponible.[/red]\n"
                    "[dim]Instala pyModeS:  pip install pyModeS --break-system-packages[/dim]"
                )

    def spectrum(self) -> None:
        if not self._modulo_ok("sa"):
            return
        self.s.sa.run()
