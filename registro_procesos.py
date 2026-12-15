"""Procesos que la aplicacion tiene lanzados ahora mismo, para la pestana Procesos del panel Dev.

Cada herramienta que ejecuta un programa aparte (el sandbox de archivos, ping, traceroute,
exiftool, wget, git) lo hace con `ejecutar`, que se comporta como ``subprocess.run`` pero deja
el proceso apuntado mientras corre: que herramienta es, su PID, quien lo pidio y desde cuando.
Desde el panel se puede matar uno que se haya quedado colgado.

Vive en memoria por lo mismo que `registro_errores`: la app corre en un solo proceso y estos
datos solo tienen sentido mientras los procesos existen.
"""

import itertools
import logging
import os
import signal
import subprocess
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from flask import has_request_context, request

log = logging.getLogger(__name__)


class ProcesoNoEncontrado(LookupError):
    """El proceso ya termino o el id no existe."""


@dataclass
class ProcesoEnCurso:
    """Un proceso apuntado.

    Attributes:
        id: Identificador propio del registro (el PID se puede reutilizar, este no).
        herramienta: Que lo lanzo, p. ej. ``sandbox:analizarPdf`` o ``traceroute``.
        ip: IP del cliente que hizo la peticion, o vacia si no vino de una.
        inicio: Fecha y hora de alta.
        pid: PID del proceso, o None mientras no se conoce (el sandbox de fork lo da tarde).
        matar: Funcion que lo mata (a el y a su grupo cuando lo tiene), o None si aun no hay.
        inicioMonotono: Reloj monotono al darlo de alta, para la duracion.
        matado: True si alguien lo mato desde el panel.
    """

    id: int
    herramienta: str
    ip: str
    inicio: str
    pid: int | None = None
    matar: Callable[[], None] | None = None
    inicioMonotono: float = field(default_factory=time.monotonic)
    matado: bool = False

    def vincular(self, pid: int, matar: Callable[[], None]) -> None:
        """Asocia el PID real y la forma de matarlo, en cuanto se conocen.

        Args:
            pid: PID del proceso.
            matar: Funcion sin argumentos que lo termina.
        """
        self.pid = pid
        self.matar = matar

    def resumen(self) -> dict:
        """Datos publicos, sin la funcion de matar."""
        return {
            "id": self.id,
            "herramienta": self.herramienta,
            "pid": self.pid,
            "ip": self.ip,
            "inicio": self.inicio,
            "segundos": round(time.monotonic() - self.inicioMonotono, 1),
            "matado": self.matado,
            "sePuedeMatar": self.matar is not None and not self.matado,
        }


class RegistroProcesos:
    """Lista de procesos en curso, segura entre los hilos de gunicorn.

    Args:
        obtenerIp: Devuelve la IP del cliente de la peticion actual. app.py inyecta la suya,
            que respeta ``confiarXForwardedFor``; por defecto, ``request.remote_addr``.

    Example:
        >>> registro = RegistroProcesos()
        >>> with registro.seguimiento("demo") as proceso:
        ...     len(registro.listar())
        1
    """

    def __init__(self, obtenerIp: Callable[[], str] | None = None) -> None:
        self.obtenerIp = obtenerIp or (lambda: request.remote_addr or "")
        self._procesos: dict[int, ProcesoEnCurso] = {}
        self._ids = itertools.count(1)
        self._candado = threading.Lock()

    def _ipActual(self) -> str:
        if not has_request_context():
            return ""
        try:
            return self.obtenerIp() or ""
        except Exception:
            # la IP es informativa: no puede impedir que la herramienta se ejecute
            log.exception("No se pudo obtener la IP para el registro de procesos")
            return ""

    @contextmanager
    def seguimiento(self, herramienta: str) -> Iterator[ProcesoEnCurso]:
        """Apunta un proceso mientras dura el bloque y lo quita al salir, falle o no.

        Args:
            herramienta: Nombre visible de lo que se ejecuta.

        Yields:
            La entrada, para llamar a ``vincular`` cuando se conozca el PID.
        """
        entrada = ProcesoEnCurso(
            next(self._ids), herramienta, self._ipActual(), datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        )
        with self._candado:
            self._procesos[entrada.id] = entrada
        try:
            yield entrada
        finally:
            with self._candado:
                self._procesos.pop(entrada.id, None)

    def desvincular(self, entrada: ProcesoEnCurso) -> None:
        """Deja la entrada sin forma de matarla porque su PID ya puede ser de otro proceso.

        Toma el mismo candado que `matar`: si el panel estaba matandolo, espera a que acabe.

        Args:
            entrada: La entrada de `seguimiento`.
        """
        with self._candado:
            entrada.matar = None

    def listar(self) -> list[dict]:
        """Procesos en curso, del mas antiguo al mas reciente."""
        with self._candado:
            procesos = list(self._procesos.values())
        return [proceso.resumen() for proceso in procesos]

    def matar(self, idProceso: int) -> dict:
        """Mata un proceso del registro.

        La entrada no se quita aqui: la quita el hilo que lo lanzo al ver que termino, que es
        quien sabe cuando ya no queda nada suyo vivo.

        Args:
            idProceso: Id del registro (no el PID).

        Returns:
            El resumen del proceso.

        Raises:
            ProcesoNoEncontrado: Si ya no esta o todavia no tiene PID.
        """
        with self._candado:
            entrada = self._procesos.get(idProceso)
            if entrada is None or entrada.matar is None:
                raise ProcesoNoEncontrado(f"El proceso {idProceso} ya termino o aun no ha arrancado.")
            # dentro del candado: el hilo dueno no puede quitar la entrada a medias
            entrada.matar()
            entrada.matado = True
        log.warning("Proceso %s (%s, PID %s) matado desde el panel Dev", idProceso, entrada.herramienta, entrada.pid)
        return entrada.resumen()

    def __len__(self) -> int:
        with self._candado:
            return len(self._procesos)


registro = RegistroProcesos()


def matarProceso(proceso: subprocess.Popen, grupo: bool) -> None:
    """Mata un proceso de ``Popen`` y, si se lanzo en su propia sesion, a todo su grupo.

    Args:
        proceso: El proceso.
        grupo: True si se lanzo con ``start_new_session`` (su PID es tambien el del grupo).
    """
    # returncode puesto = ya recogido: su PID puede ser de otro proceso y no se toca
    if proceso.returncode is not None:
        return
    if grupo and os.name == "posix":
        try:
            os.killpg(proceso.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        return
    proceso.kill()


def ejecutar(
    comando: list[str], *, herramienta: str, input: bytes | str | None = None, capture_output: bool = False,
    timeout: float | None = None, check: bool = False, **opciones: Any,
) -> subprocess.CompletedProcess:
    """Igual que ``subprocess.run``, pero el proceso queda en el registro mientras corre.

    Mismas reglas que ``subprocess.run``: al pasar el plazo se mata y se relanza
    ``TimeoutExpired``; con ``check`` un codigo distinto de 0 lanza ``CalledProcessError``.

    Args:
        comando: Programa y argumentos, como lista (nunca con shell).
        herramienta: Nombre que se muestra en el panel.
        input: Datos para su entrada estandar.
        capture_output: Captura stdout y stderr.
        timeout: Segundos tras los que se mata.
        check: Lanza si termina con error.
        **opciones: El resto de argumentos de ``subprocess.Popen``.

    Returns:
        El ``CompletedProcess``, como ``subprocess.run``.

    Raises:
        subprocess.TimeoutExpired: Si pasa el plazo.
        subprocess.CalledProcessError: Con ``check`` y codigo distinto de 0.
        OSError: Si el programa no se puede ejecutar.

    Example:
        >>> ejecutar(["git", "--version"], herramienta="git", capture_output=True, text=True).returncode
        0
    """
    if input is not None:
        opciones["stdin"] = subprocess.PIPE
    if capture_output:
        opciones["stdout"] = opciones["stderr"] = subprocess.PIPE
    grupo = bool(opciones.get("start_new_session"))
    with registro.seguimiento(herramienta) as entrada, subprocess.Popen(comando, **opciones) as proceso:
        entrada.vincular(proceso.pid, lambda: matarProceso(proceso, grupo))
        try:
            salida, errores = proceso.communicate(input, timeout=timeout)
        except subprocess.TimeoutExpired as error:
            # lo mismo que hace subprocess.run: matar y recoger lo que quede
            matarProceso(proceso, grupo)
            if os.name == "nt":
                error.stdout, error.stderr = proceso.communicate()
            else:
                proceso.wait()
            raise
        except BaseException:
            matarProceso(proceso, grupo)
            raise
        codigo = proceso.poll()
    resultado = subprocess.CompletedProcess(comando, codigo, salida, errores)
    if check:
        resultado.check_returncode()
    return resultado
