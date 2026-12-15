from __future__ import annotations

import os
from pathlib import Path
from typing import Any

from rich import box
from rich.markup import escape
from rich.table import Table

from core.async_runtime import AsyncRuntime
from core.kernel_firewall import (
    FirewallError,
    KernelFirewall,
    descubrir_ips_criticas,
    normalizar_ip,
)
from core.roles import Permission
from core.tactical_soc import (
    FeedSimulado,
    IngestaSuricata,
    ReglaRespuesta,
    ResponsePlaybook,
    TacticalSOC,
)


class SOCManager:
    NOMBRE_TAREA = "tactical_soc"
    RUTA_EVE_JSON_DEFAULT = Path("/var/log/suricata/eve.json")

    def __init__(self, sentinel: Any, runtime: AsyncRuntime) -> None:
        self._sentinel = sentinel
        self._runtime = runtime
        self._fw: KernelFirewall | None = None
        self._soc: TacticalSOC | None = None
        self._modo = ""

    def _firewall(self) -> KernelFirewall:
        # Una sola instancia: el SOC y los comandos comparten el historial
        # de reincidencias.
        if self._fw is None:
            self._fw = KernelFirewall()
        return self._fw

    @property
    def activo(self) -> bool:
        return self._runtime.tarea_activa(self.NOMBRE_TAREA)

    def _permitido(self, permiso: Permission, accion: str) -> bool:
        # Defensa en profundidad: el despachador ya filtra, pero estas acciones
        # también pueden llegar por otra vía. Si el sentinel no tiene control de
        # acceso (dobles de prueba) no se restringe nada.
        requiere = getattr(self._sentinel, "requiere", None)
        return True if requiere is None else bool(requiere(permiso, accion))

    def iniciar(
        self,
        ruta_eve_json: str | None = None,
        dry_run: bool = True,
        simular: bool = False,
    ) -> None:
        c = self._sentinel.console
        if not self._permitido(Permission.SOC_START, "soc start"):
            return
        if self.activo:
            c.print("[orange3][!] El SOC táctico ya está en ejecución.[/orange3]")
            return

        if not self._runtime.activo:
            self._runtime.iniciar()

        if simular:
            eventos_falsos = [
                {
                    "event_type": "alert",
                    "src_ip": "192.168.1.100",
                    "alert": {"severity": 1, "signature": "ET SCAN Potential SSH Scan"},
                },
                {
                    "event_type": "alert",
                    "src_ip": "10.0.0.50",
                    "alert": {
                        "severity": 1,
                        "signature": "ET MALWARE Possible Cobalt Strike",
                    },
                },
            ]
            ingesta = FeedSimulado(eventos_falsos, intervalo=4.0)
            c.print(
                "[cyan][*] Usando FeedSimulado (inyectando ataques de prueba)...[/cyan]"
            )
        else:
            ruta = Path(ruta_eve_json) if ruta_eve_json else self.RUTA_EVE_JSON_DEFAULT
            ingesta = IngestaSuricata(ruta)
            c.print(
                f"[cyan][*] Leyendo logs de Suricata en: {escape(str(ruta))} "
                f"(solo alertas nuevas)[/cyan]"
            )
            if not ruta.exists():
                c.print(
                    f"[orange3][!] {escape(str(ruta))} no existe todavía: el SOC "
                    f"esperará a que Suricata lo cree "
                    f"(¿está instalado y en marcha?).[/orange3]"
                )

        def _alerta_visual(evento: dict[str, Any]) -> None:
            alerta = evento.get("alert")
            alerta = alerta if isinstance(alerta, dict) else {}
            # Lo que viene del log nunca se interpreta como markup de rich.
            ip = escape(str(evento.get("src_ip", "Desconocida")))
            firma = escape(str(alerta.get("signature", "Ataque detectado")))
            try:
                sev = int(alerta.get("severity", 3))
            except (TypeError, ValueError):
                sev = 3
            etiqueta, color = {
                1: ("ALERTA CRÍTICA", "bold red"),
                2: ("ALERTA", "bold orange3"),
            }.get(sev, ("aviso", "dim"))
            self._sentinel.console.print(
                f"\n[{color}]\\[SOC] {etiqueta}:[/{color}] "
                f"[yellow]{firma}[/yellow] desde [bold white]{ip}[/bold white]"
            )

        # Nunca bloquear la IP desde la que estás administrando el equipo.
        ssh_ip = (os.environ.get("SSH_CLIENT") or "").split()[:1]
        # Y tampoco las propias, el gateway y el DNS: un atacante podría
        # falsificar su origen con ellas para que el SOC te desconecte.
        criticas = descubrir_ips_criticas()
        protegidas = frozenset(
            n for n in map(normalizar_ip, {"127.0.0.1", "::1", *ssh_ip, *criticas}) if n
        )
        regla = ReglaRespuesta(
            severidad_minima=1,
            cooldown_seg=30.0,
            ips_protegidas=protegidas,
            dry_run=dry_run,
        )
        c.print(
            f"[dim][*] {len(protegidas)} IP protegidas automáticamente "
            f"(propias, gateway, DNS, tu sesión SSH).[/dim]"
        )
        usar_nft = (not dry_run) and KernelFirewall.disponible()

        workspace = getattr(self._sentinel, "workspace", Path.cwd())
        operator_id = getattr(self._sentinel, "operator_id", "op-mariano")

        async def _fabrica_tarea() -> None:
            assert self._runtime.loop is not None
            firewall: KernelFirewall | None = None
            if usar_nft:
                firewall = self._firewall()
                try:
                    await self._runtime.loop.run_in_executor(
                        None, firewall.asegurar_tabla, regla.ips_protegidas
                    )
                except FirewallError as exc:
                    firewall = None
                    c.print(
                        f"[red][!] nftables no disponible ({exc}). "
                        f"Se usará iptables sin caducidad.[/red]"
                    )
            playbook = ResponsePlaybook(
                loop=self._runtime.loop,
                workspace=workspace,
                operator_id=operator_id,
                firewall=firewall,
            )
            soc = TacticalSOC(ingesta, playbook, regla, on_alerta=_alerta_visual)
            self._soc = soc
            await soc.ejecutar()

        if dry_run:
            modo = "DRY-RUN (simulando bloqueo)"
        elif usar_nft:
            modo = "AUTÓNOMO (bloqueo nftables en el kernel, con caducidad)"
        else:
            modo = "AUTÓNOMO (bloqueo iptables real)"
        self._modo = modo
        self._soc = None
        self._runtime.lanzar_tarea(self.NOMBRE_TAREA, _fabrica_tarea)
        c.print(
            f"[sea_green3][+] SOC táctico activo[/sea_green3] — modo: [bold]{modo}[/bold]"
        )
        self._sentinel.log.info(f"SOC táctico iniciado (modo={modo}).", "SOCManager")

    def detener(self) -> None:
        c = self._sentinel.console
        if not self._permitido(Permission.SOC_STOP, "soc stop"):
            return
        if not self.activo:
            c.print("[orange3][!] El SOC táctico no está en ejecución.[/orange3]")
            return
        self._runtime.cancelar_tarea(self.NOMBRE_TAREA)
        c.print("[grey58][+] SOC táctico detenido.[/grey58]")
        self._sentinel.log.info("SOC táctico detenido.", "SOCManager")

    def estado(self) -> None:
        c = self._sentinel.console
        if not self.activo:
            error = self._runtime.error_de(self.NOMBRE_TAREA)
            if error is not None:
                c.print(
                    f"[red][soc] Se detuvo por un error: "
                    f"{escape(type(error).__name__)}: {escape(str(error))}[/red]"
                )
                return
            c.print(
                "[dim][soc] Inactivo. Usa [bold white]soc start[/bold white] para iniciarlo.[/dim]"
            )
            return
        c.print(f"[sea_green3][soc] Activo[/sea_green3] — {escape(self._modo)}")
        st = self._soc.estadisticas if self._soc is not None else None
        if st is None:
            return
        c.print(
            f"[dim]  alertas: [white]{st['alertas']}[/white]  ·  "
            f"respondidas: [white]{st['respondidas']}[/white]  ·  "
            f"bajo umbral: {st['bajo_umbral']}  ·  protegidas: {st['protegidas']}  ·  "
            f"en cooldown: {st['cooldown']}  ·  IP inválida: {st['ip_invalida']}  ·  "
            f"errores: {'[red]' if st['errores'] else ''}{st['errores']}"
            f"{'[/red]' if st['errores'] else ''}[/dim]"
        )

    # ── gestión manual de bloqueos ───────────────────────────────────────
    @staticmethod
    def _fmt_seg(seg: int | None) -> str:
        if seg is None:
            return "—"
        h, resto = divmod(max(0, int(seg)), 3600)
        m, s = divmod(resto, 60)
        if h:
            return f"{h}h {m:02d}m"
        return f"{m}m {s:02d}s" if m else f"{s}s"

    def bloqueos(self) -> None:
        c = self._sentinel.console
        if not KernelFirewall.disponible():
            c.print(
                "[orange3][!] nftables no está instalado "
                "(sudo apt install nftables).[/orange3]"
            )
            return
        fw = self._firewall()
        try:
            if not fw.tabla_existe():
                c.print(
                    "[dim][soc] Aún no hay bloqueos: la tabla se crea al "
                    "iniciar [bold white]soc start --live[/bold white].[/dim]"
                )
                return
            activos = fw.listar()
        except FirewallError as exc:
            c.print(f"[red][!] {exc}[/red]")
            return
        if not activos:
            c.print("[dim][soc] No hay IP bloqueadas ahora mismo.[/dim]")
            return

        tabla = Table(
            title="IP bloqueadas en el kernel",
            box=box.SIMPLE_HEAD,
            header_style="bold green",
            title_style="bold red",
        )
        tabla.add_column("IP", style="white", no_wrap=True)
        tabla.add_column("Restan", justify="right", style="yellow")
        tabla.add_column("Duración", justify="right", style="dim")
        for fila in sorted(
            activos, key=lambda f: f.get("restan_seg") or 0, reverse=True
        ):
            tabla.add_row(
                str(fila["ip"]),
                self._fmt_seg(fila.get("restan_seg")),
                self._fmt_seg(fila.get("total_seg")),
            )
        c.print(tabla)
        c.print(
            "[dim]Caducan solas. Quitar una: "
            "[bold white]soc desbloquear <ip>[/bold white][/dim]"
        )

    def desbloquear(self, args: list[str]) -> None:
        c = self._sentinel.console
        if not self._permitido(Permission.IP_UNBLOCK, "soc desbloquear"):
            return
        if not args:
            c.print(
                "[orange3]Uso: soc desbloquear <ip>   |   "
                "soc desbloquear --todo[/orange3]"
            )
            return
        if not KernelFirewall.disponible():
            c.print(
                "[orange3][!] nftables no está instalado "
                "(sudo apt install nftables).[/orange3]"
            )
            return
        fw = self._firewall()
        objetivo = args[0]
        try:
            if objetivo in ("--todo", "--all", "todo", "all"):
                n = len(fw.listar())
                if n == 0:
                    c.print("[dim][soc] No hay bloqueos que quitar.[/dim]")
                    return
                try:
                    resp = (
                        c.input(
                            f"[bold orange3]¿Quitar los {n} bloqueos? (s/N): "
                            f"[/bold orange3]"
                        )
                        .strip()
                        .lower()
                    )
                except (KeyboardInterrupt, EOFError):
                    resp = ""
                if resp not in ("s", "si", "sí", "y", "yes"):
                    c.print("[dim]Cancelado.[/dim]")
                    return
                fw.vaciar()
                c.print(f"[sea_green3][+] {n} bloqueos eliminados.[/sea_green3]")
                self._sentinel.log.info(
                    f"Bloqueos eliminados manualmente ({n}).", "SOCManager"
                )
            elif fw.desbloquear(objetivo):
                c.print(f"[sea_green3][+] {objetivo} desbloqueada.[/sea_green3]")
                self._sentinel.log.info(
                    f"IP {objetivo} desbloqueada manualmente.", "SOCManager"
                )
            else:
                c.print(f"[dim][soc] {objetivo} no estaba bloqueada.[/dim]")
        except FirewallError as exc:
            c.print(f"[red][!] {exc}[/red]")
