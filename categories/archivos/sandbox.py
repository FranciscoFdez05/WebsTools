"""Lanzador del proceso aislado donde se procesan los archivos subidos.

Las rutas de Analisis de Archivos no llaman a la logica directamente: piden la herramienta por
su nombre a ``ejecutar``, que la corre en ``sandbox_proceso.py``, un proceso de un solo uso con
plazo, limites de recursos, directorio temporal propio y un entorno sin los secretos de la
aplicacion. En Linux el kernel le quita ademas la red y el resto del disco
(``aislamiento_linux.py``).

En Windows, que solo se usa para desarrollar, no hay equivalente y queda el proceso con plazo.
"""

import logging
import os
import signal
import subprocess
import sys
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from typing import IO, Any

from werkzeug.exceptions import ServiceUnavailable

from config import Config

from .sandbox_proceso import HERRAMIENTAS, MAX_BYTES_FICHERO, codificarMensaje, decodificarMensaje

logger = logging.getLogger(__name__)

RUTA_PROCESO_SANDBOX = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_proceso.py")
MAX_BYTES_DIAGNOSTICO = 4096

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


def _leerRespuesta(fichero: IO[bytes]) -> bytes:
    fichero.seek(0)
    contenido = fichero.read(MAX_BYTES_FICHERO + 1)
    if len(contenido) > MAX_BYTES_FICHERO:
        raise ValueError("Respuesta demasiado grande")
    return contenido


def _lanzar(nombreHerramienta: str, peticion: bytes, plazoSegundos: int) -> tuple[bytes, int, str]:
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
                sys.executable, "-I", RUTA_PROCESO_SANDBOX, nombreHerramienta, str(Config.sandboxMemoriaMb),
                str(plazoSegundos), str(int(Config.sandboxExigirAislamiento)), str(descriptorPid),
            ],
            input=peticion, stdout=salida, stderr=diagnostico, check=False, timeout=plazoSegundos,
            cwd=directorioTemporal, env=_entornoMinimo(directorioTemporal), **opcionesGrupo,
        )
        return _leerRespuesta(salida), proceso.returncode, _leerFinal(diagnostico, MAX_BYTES_DIAGNOSTICO)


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
    """
    if nombreHerramienta not in HERRAMIENTAS:
        raise KeyError(nombreHerramienta)
    respuesta, codigoSalida, diagnostico = _lanzar(nombreHerramienta, codificarMensaje(argumentos), plazoSegundos)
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

    Example:
        >>> ejecutar("generarHashes", b"hola")["md5"]
        '4d186321c1a7f0f354b297e8914ab240'
    """
    plazoSegundos = Config.sandboxPlazoSegundos
    try:
        return solicitar(nombreHerramienta, *argumentos, plazoSegundos=plazoSegundos)
    except subprocess.TimeoutExpired:
        logger.warning("%s supero el plazo de %s s en el sandbox", nombreHerramienta, plazoSegundos)
        raise ValueError(f"El analisis supero el plazo de {plazoSegundos} s y se detuvo")
