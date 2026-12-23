"""Lanzador del proceso aislado donde se procesan los archivos subidos.

Las rutas de Analisis de Archivos no llaman a la logica directamente: piden la herramienta por
su nombre a ``ejecutar``, que la corre en ``sandbox_proceso.py``, un proceso de un solo uso con
plazo, limites de recursos, directorio temporal propio y un entorno sin los secretos de la
aplicacion. En Linux el kernel le quita ademas la red y el resto del disco
(``aislamiento_linux.py``).

En Windows, que solo se usa para desarrollar, no hay equivalente y queda el proceso con plazo.

Rendimiento y robustez:

- En Linux el proceso no arranca un interprete nuevo: lo crea con fork un servidor que ya tiene
  las bibliotecas cargadas (``sandbox_servidor.py``, ``[sandbox] servidorFork``). Si ese
  servidor falla, se vuelve solo al proceso nuevo.
- Como mucho ``[sandbox] maxSimultaneos`` procesos a la vez; el resto espera su turno hasta
  ``esperaSegundos`` y despues recibe un 503.
"""

import collections
import logging
import os
import signal
import subprocess
import sys
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import IO, Any

from werkzeug.exceptions import ServiceUnavailable

import limites_peticion
import registro_procesos
from config import Config

from . import sandbox_fork
from .sandbox_proceso import HERRAMIENTAS, MAX_BYTES_FICHERO, codificarMensaje, decodificarMensaje
from .sandbox_servidor import Orden

logger = logging.getLogger(__name__)

RUTA_PROCESO_SANDBOX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_proceso.py")
MAX_BYTES_DIAGNOSTICO = 4096
# el limite de CPU del kernel es la red de seguridad por si nadie corta el proceso. Igual al
# plazo, a veces saltaba antes que el y el usuario veia "termino sin respuesta" en vez del aviso
# de que se habia agotado el tiempo
MARGEN_CPU_SEGUNDOS = 2
# entrada del panel Dev de la peticion en curso. Por contexto y no por argumento: los tests
# sustituyen _lanzar y _lanzarConFork con su firma actual
_procesoActual: ContextVar["registro_procesos.ProcesoEnCurso | None"] = ContextVar("procesoSandbox", default=None)

# lista blanca y no negra: SECRET_KEY, AJUSTES_PASSWORD o cualquier secreto que se anada en el
# futuro se quedan fuera sin tener que acordarse de excluirlos. SYSTEMROOT la exige Python en
# Windows; LD_LIBRARY_PATH, los Python compilados con biblioteca compartida
VARIABLES_HEREDADAS = ("PATH", "SYSTEMROOT", "LD_LIBRARY_PATH", "WEBTOOLS_USAR_LIBMAGIC")


class FalloHerramientaError(RuntimeError):
    """La herramienta fallo por un error de programacion, no por el archivo."""


class AislamientoNoDisponible(ServiceUnavailable):
    """El servidor no puede aislar el analisis y esta configurado para exigirlo (HTTP 503)."""

    description = (
        "El servidor no puede aislar el analisis de archivos y por seguridad no lo ejecuta. "
        "El motivo esta en los logs; se configura en [sandbox] exigirAislamiento de config.ini."
    )


class SandboxOcupado(ServiceUnavailable):
    """Todos los procesos de analisis estan ocupados y la espera se agoto (HTTP 503)."""

    description = (
        "El servidor esta analizando otros archivos y no quedan procesos libres. "
        "Vuelve a intentarlo en unos segundos."
    )


class LimiteSimultaneos:
    """Reparte turnos entre los hilos que quieren lanzar un proceso de analisis.

    - Por orden de llegada: un hilo no adelanta a otro que esperaba antes.
    - Como mucho ``maxEnEspera`` hilos esperando. Cada uno es un hilo de gunicorn que no
      atiende nada mas; por encima, 503 al momento para que la web siga respondiendo.
    - Los maximos se consultan durante la espera y no al crear el objeto: se cambian desde
      Ajustes sin reiniciar y quien espera lo nota en menos de ``INTERVALO_REVISION_SEGUNDOS``.

    Args:
        maximo: Devuelve cuantos turnos puede haber a la vez.
        maxEnEspera: Devuelve cuantos hilos pueden esperar turno a la vez.
    """

    # sin aviso al cambiar el maximo desde Ajustes, quien espera lo vuelve a mirar cada tanto
    INTERVALO_REVISION_SEGUNDOS = 1.0

    def __init__(self, maximo: Callable[[], int], maxEnEspera: Callable[[], int] = lambda: sys.maxsize) -> None:
        self._maximo = maximo
        self._maxEnEspera = maxEnEspera
        self._condicion = threading.Condition()
        self._enUso = 0
        self._cola: collections.deque[object] = collections.deque()

    @property
    def enUso(self) -> int:
        """Turnos tomados ahora mismo."""
        return self._enUso

    @property
    def enEspera(self) -> int:
        """Hilos esperando turno ahora mismo."""
        return len(self._cola)

    @contextmanager
    def turno(self, esperaSegundos: float) -> Iterator[None]:
        """Toma un turno mientras dura el bloque.

        Args:
            esperaSegundos: Tiempo maximo de espera hasta que quede uno libre.

        Raises:
            SandboxOcupado: Si ya esperan demasiados hilos o no queda turno en ese tiempo.
        """
        self._entrar(esperaSegundos)
        try:
            yield
        finally:
            with self._condicion:
                self._enUso -= 1
                # todos: el primero de la cola no tiene por que ser el que despierte
                self._condicion.notify_all()

    def _entrar(self, esperaSegundos: float) -> None:
        with self._condicion:
            if not self._cola and self._enUso < self._maximo():
                self._enUso += 1
                return
            if len(self._cola) >= self._maxEnEspera():
                raise SandboxOcupado()
            billete = object()
            self._cola.append(billete)
            limite = time.monotonic() + esperaSegundos
            try:
                while not (self._cola[0] is billete and self._enUso < self._maximo()):
                    restante = limite - time.monotonic()
                    if restante <= 0:
                        raise SandboxOcupado()
                    self._condicion.wait(min(restante, self.INTERVALO_REVISION_SEGUNDOS))
                self._enUso += 1
            finally:
                self._cola.remove(billete)
                # el siguiente de la cola puede tener ya sitio
                self._condicion.notify_all()


# Ajustes > recargar herramientas hace importlib.reload de este modulo: un limitador nuevo
# empezaria a cero con analisis aun en curso y dejaria pasar mas de los permitidos
_turnos = globals().get("_turnos") or LimiteSimultaneos(
    lambda: Config.sandboxMaxSimultaneos, lambda: Config.sandboxMaxEnEspera,
)


def _entornoMinimo(directorioTemporal: str) -> dict[str, str]:
    entorno = {nombre: os.environ[nombre] for nombre in VARIABLES_HEREDADAS if nombre in os.environ}
    entorno["LANG"] = "C.UTF-8"
    for nombre in ("TMPDIR", "TEMP", "TMP", "HOME"):
        entorno[nombre] = directorioTemporal
    return entorno


@contextmanager
def _grupoDesechable() -> Iterator[dict[str, Any]]:
    """Opciones para lanzar un proceso en su propio grupo, que se mata entero al salir.

    Matar solo al proceso dejaria vivos los que el hubiera creado (exiftool, o lo que lance un
    archivo hostil). El proceso anuncia su PID por una tuberia nada mas arrancar.

    Yields:
        Argumentos de ``subprocess.run``; vacios en Windows, que no tiene grupos de procesos.
    """
    if os.name != "posix":
        yield {}
        return
    lectura, escritura = os.pipe()
    try:
        yield {"start_new_session": True, "pass_fds": (escritura,)}
    finally:
        os.close(escritura)
        with os.fdopen(lectura, "rb") as tuberia:
            # sin bloquear: si el proceso no llego a arrancar no hay nada que leer
            os.set_blocking(tuberia.fileno(), False)
            pid = tuberia.read()
        if pid:
            try:
                os.killpg(int(pid), signal.SIGKILL)
            except ProcessLookupError:
                # lo normal: el grupo ya habia terminado
                pass


def _leerFinal(fichero: IO[bytes], maximoBytes: int) -> str:
    tamano = fichero.seek(0, os.SEEK_END)
    fichero.seek(max(0, tamano - maximoBytes))
    return fichero.read(maximoBytes).decode("utf-8", errors="replace").strip()


def _leerRespuesta(fichero: IO[bytes], bytesPeticion: int) -> bytes:
    # eliminar o editar metadatos devuelve el archivo entero: el tope crece con lo subido
    maximoBytes = max(MAX_BYTES_FICHERO, 2 * bytesPeticion)
    fichero.seek(0)
    contenido = fichero.read(maximoBytes + 1)
    if len(contenido) > maximoBytes:
        raise ValueError("Respuesta demasiado grande")
    return contenido


# tambien se conserva al recargar: uno nuevo dejaria el anterior vivo sin nadie que lo pare.
# catalogo.recargarHerramientas lo para al terminar para que cargue el codigo nuevo
_servidorFork = globals().get("_servidorFork") or sandbox_fork.ServidorFork(lambda: _entornoMinimo(tempfile.gettempdir()))


def detenerServidorFork() -> None:
    """Para el servidor de fork para que el siguiente analisis cargue el codigo de disco.

    Se llama al recargar las herramientas: el servidor guarda los modulos que importo al
    arrancar.
    """
    _servidorFork.detener()


def estadoPanel() -> dict[str, Any]:
    """Como esta el sandbox ahora mismo, para la pestana Sandbox del panel Dev.

    Returns:
        Ajustes vigentes, turnos ocupados y en espera, y el estado del servidor de fork.
    """
    return {
        "plataforma": sys.platform,
        "ajustes": {
            "plazoSegundos": Config.sandboxPlazoSegundos,
            "memoriaMb": Config.sandboxMemoriaMb,
            "maxSimultaneos": Config.sandboxMaxSimultaneos,
            "esperaSegundos": Config.sandboxEsperaSegundos,
            "maxEnEspera": Config.sandboxMaxEnEspera,
            "exigirAislamiento": bool(Config.sandboxExigirAislamiento),
            "servidorFork": bool(Config.sandboxServidorFork),
        },
        "turnos": {"enUso": _turnos.enUso, "enEspera": _turnos.enEspera},
        "servidorFork": {"disponible": sandbox_fork.disponible(), **_servidorFork.estado()},
        "herramientas": sorted(HERRAMIENTAS),
    }


def _memoriaPara(nombreHerramienta: str) -> int:
    """Memoria maxima del proceso: la de quien hace la peticion, o menos si la herramienta tiene su tope."""
    memoriaMb = limites_peticion.memoriaSandboxMb()
    topeHerramienta = HERRAMIENTAS[nombreHerramienta].memoriaMaxMb
    return memoriaMb if topeHerramienta is None else min(memoriaMb, topeHerramienta)


def _lanzar(nombreHerramienta: str, peticion: bytes, plazoSegundos: int) -> tuple[bytes, int, str]:
    """Corre la herramienta con el servidor de fork si se puede y, si no, en un proceso nuevo.

    Returns:
        La respuesta, el codigo de salida y el final del diagnostico.

    Raises:
        subprocess.TimeoutExpired: Si supera el plazo.
        ValueError: Si la respuesta es demasiado grande.
    """
    if Config.sandboxServidorFork and sandbox_fork.disponible():
        try:
            return _lanzarConFork(nombreHerramienta, peticion, plazoSegundos)
        except sandbox_fork.ServidorForkNoDisponible as error:
            # el motivo real ya esta en el log de sandbox_fork
            logger.debug("%s va a un proceso nuevo: %s", nombreHerramienta, error)
    return _lanzarProceso(nombreHerramienta, peticion, plazoSegundos)


def _lanzarConFork(nombreHerramienta: str, peticion: bytes, plazoSegundos: int) -> tuple[bytes, int, str]:
    """Como ``_lanzarProceso``, pero el hijo lo crea el servidor de fork.

    Raises:
        sandbox_fork.ServidorForkNoDisponible: Si no se llego a crear el hijo.
        subprocess.TimeoutExpired: Si supera el plazo.
        ValueError: Si la respuesta es demasiado grande.
    """
    # ficheros propios de este intento: si falla y se repite en un proceso nuevo, nada se mezcla
    with (
        tempfile.TemporaryDirectory(prefix="webtools-", ignore_cleanup_errors=True) as directorioTemporal,
        tempfile.TemporaryFile() as salida,
        tempfile.TemporaryFile() as diagnostico,
    ):
        orden = Orden(
            nombreHerramienta, _memoriaPara(nombreHerramienta), plazoSegundos + MARGEN_CPU_SEGUNDOS, bool(Config.sandboxExigirAislamiento),
            directorioTemporal,
        )
        codigoSalida = _servidorFork.ejecutar(
            orden, peticion, salida, diagnostico, plazoSegundos, avisarHijo=_apuntarHijo(_procesoActual.get()),
        )
        return _leerRespuesta(salida, len(peticion)), codigoSalida, _leerFinal(diagnostico, MAX_BYTES_DIAGNOSTICO)


def _apuntarHijo(entrada: registro_procesos.ProcesoEnCurso | None) -> Callable[[int | None], None] | None:
    """Callback que deja en el panel Dev el PID del hijo de fork y la forma de matarlo.

    Args:
        entrada: La del registro de procesos para esta peticion, o None fuera de `solicitar`.

    Returns:
        La funcion para ``ServidorFork.ejecutar``, o None si no hay entrada.
    """
    if entrada is None:
        return None

    def avisar(pid: int | None) -> None:
        if pid is None:
            registro_procesos.registro.desvincular(entrada)
        else:
            entrada.vincular(pid, lambda: sandbox_fork._matarGrupo(pid))

    return avisar


def _lanzarProceso(nombreHerramienta: str, peticion: bytes, plazoSegundos: int) -> tuple[bytes, int, str]:
    """Corre el proceso y devuelve su respuesta, su codigo de salida y su diagnostico.

    La salida va a ficheros y no a tuberias: subprocess acumularia en la memoria de la
    aplicacion todo lo que un proceso comprometido quisiera escribir. En un fichero la corta
    ``RLIMIT_FSIZE``.

    Raises:
        subprocess.TimeoutExpired: Si supera el plazo.
        ValueError: Si la respuesta es demasiado grande.
    """
    # el directorio se borra al salir, tambien si el proceso muere a medias y no limpia
    with (
        tempfile.TemporaryDirectory(prefix="webtools-", ignore_cleanup_errors=True) as directorioTemporal,
        tempfile.TemporaryFile() as salida,
        tempfile.TemporaryFile() as diagnostico,
        _grupoDesechable() as opcionesGrupo,
    ):
        descriptorPid = opcionesGrupo["pass_fds"][0] if opcionesGrupo else -1
        # -I aisla el interprete del directorio actual y de las variables PYTHON*; las
        # dependencias del entorno virtual siguen disponibles porque son su site-packages
        proceso = subprocess.run(
            [
                sys.executable, "-I", RUTA_PROCESO_SANDBOX, nombreHerramienta, str(_memoriaPara(nombreHerramienta)),
                str(plazoSegundos + MARGEN_CPU_SEGUNDOS), str(int(Config.sandboxExigirAislamiento)), str(descriptorPid),
            ],
            input=peticion, stdout=salida, stderr=diagnostico, check=False, timeout=plazoSegundos,
            cwd=directorioTemporal, env=_entornoMinimo(directorioTemporal), **opcionesGrupo,
        )
        return _leerRespuesta(salida, len(peticion)), proceso.returncode, _leerFinal(diagnostico, MAX_BYTES_DIAGNOSTICO)


def solicitar(nombreHerramienta: str, *argumentos: Any, plazoSegundos: int) -> Any:
    """Ejecuta una herramienta en el proceso aislado y deja el plazo agotado a quien llama.

    Args:
        nombreHerramienta: Una de ``HERRAMIENTAS``.
        *argumentos: Argumentos de la funcion: ``bytes`` o valores serializables a JSON.
        plazoSegundos: Segundos tras los que se mata el proceso.

    Returns:
        Lo que devuelva la funcion.

    Raises:
        KeyError: Si la herramienta no esta permitida (error de programacion, no del usuario).
        ValueError: Si rechaza el archivo o si el proceso muere al leerlo.
        subprocess.TimeoutExpired: Si supera el plazo.
        FalloHerramientaError: Si la herramienta falla por un error propio.
        AislamientoNoDisponible: Si el sistema no permite aislarla y se exige.
        SandboxOcupado: Si no queda un proceso libre en ``[sandbox] esperaSegundos``.
    """
    if nombreHerramienta not in HERRAMIENTAS:
        raise KeyError(nombreHerramienta)
    with (
        _turnos.turno(Config.sandboxEsperaSegundos),
        registro_procesos.registro.seguimiento(f"sandbox:{nombreHerramienta}") as entrada,
    ):
        marca = _procesoActual.set(entrada)
        try:
            peticion = codificarMensaje(argumentos, maxPixeles=limites_peticion.maxPixelesImagen())
            respuesta, codigoSalida, diagnostico = _lanzar(nombreHerramienta, peticion, plazoSegundos)
        finally:
            _procesoActual.reset(marca)
    try:
        cabecera, valores = decodificarMensaje(respuesta)
        esResultado = isinstance(cabecera.get("esTupla"), bool) and (cabecera["esTupla"] or len(valores) == 1)
        if not esResultado and not cabecera.keys() & {"error", "fallo", "aislamiento"}:
            raise ValueError("Respuesta sin la forma esperada")
    except ValueError:
        # segfault de una biblioteca nativa o limite de CPU: lo provoca el archivo. El detalle va
        # al log y no al usuario
        logger.error("%s termino sin respuesta valida (codigo %s): %s", nombreHerramienta, codigoSalida, diagnostico)
        raise ValueError("No se pudo procesar el archivo (el proceso de analisis termino sin respuesta)")
    if "aislamiento" in cabecera:
        logger.error("No se puede aislar %s: %s", nombreHerramienta, cabecera["aislamiento"])
        raise AislamientoNoDisponible()
    if "fallo" in cabecera:
        raise FalloHerramientaError(f"{nombreHerramienta} fallo en el proceso aislado:\n{diagnostico}")
    if "error" in cabecera:
        raise ValueError(str(cabecera["error"]))
    if diagnostico:
        logger.warning("%s: %s", nombreHerramienta, diagnostico)
    return tuple(valores) if cabecera["esTupla"] else valores[0]


def ejecutar(nombreHerramienta: str, *argumentos: Any) -> Any:
    """Ejecuta una herramienta de archivos en el proceso aislado con el plazo configurado.

    Args:
        nombreHerramienta: Una de ``HERRAMIENTAS``.
        *argumentos: Argumentos de la funcion: ``bytes`` o valores serializables a JSON.

    Returns:
        Lo que devuelva la funcion.

    Raises:
        ValueError: Si rechaza el archivo, se agota el plazo o el proceso muere al leerlo.
        FalloHerramientaError: Si la herramienta falla por un error propio.
        AislamientoNoDisponible: Si el sistema no permite aislarla y se exige.
        SandboxOcupado: Si no queda un proceso libre en ``[sandbox] esperaSegundos``.

    Example:
        >>> ejecutar("generarHashes", b"hola")["md5"]
        '4d186321c1a7f0f354b297e8914ab240'
    """
    plazoSegundos = limites_peticion.plazoSandboxSegundos()
    try:
        return solicitar(nombreHerramienta, *argumentos, plazoSegundos=plazoSegundos)
    except subprocess.TimeoutExpired:
        logger.warning("%s supero el plazo de %s s en el sandbox", nombreHerramienta, plazoSegundos)
        raise ValueError(f"El analisis supero el plazo de {plazoSegundos} s y se detuvo")
