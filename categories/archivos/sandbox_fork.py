"""Cliente del servidor de fork del sandbox (ver ``sandbox_servidor.py``).

Adapter entre ``sandbox.py`` y el proceso auxiliar: lo arranca cuando hace falta, le envia
cada orden con sus descriptores, le pasa la peticion por una tuberia, espera el PID y el final
del hijo con el plazo de la peticion y mata el grupo del hijo si se agota.

Cuando algo falla lanza ``ServidorForkNoDisponible`` y ``sandbox.py`` usa el proceso nuevo de
siempre. Solo se da el servidor por roto con pruebas (ha muerto, no contesta o contesta
basura): el fallo de una peticion no corta los analisis de las demas. Tras un arranque fallido
espera un rato antes de reintentarlo, y mientras arranca las peticiones van a un proceso nuevo
en vez de esperar.
"""

import json
import logging
import os
import selectors
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from typing import IO, Any

from .sandbox_servidor import MAX_BYTES_LISTO, Orden, codificarOrden, interpretarListo

logger = logging.getLogger(__name__)

RUTA_SERVIDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "sandbox_servidor.py")
# importar Pillow, pypdf, oletools y libmagic en un servidor lento o recien arrancado
PLAZO_ARRANQUE_SEGUNDOS = 30
# el servidor recibe la orden y responde el PID justo despues del fork
PLAZO_SERVIDOR_SEGUNDOS = 5
ESPERA_TRAS_FALLO_SEGUNDOS = 60
MAX_BYTES_MENSAJE = 256
BYTES_POR_ESCRITURA = 1024 * 1024


class ServidorForkNoDisponible(RuntimeError):
    """El servidor de fork no puede atender la orden; hay que usar un proceso nuevo."""


def disponible() -> bool:
    """Si este sistema tiene lo que necesita el servidor de fork.

    Que la llamada ``pidfd_open`` funcione de verdad (un perfil seccomp puede bloquearla) lo
    comprueba el propio servidor al arrancar.

    Returns:
        True en Linux con ``fork``, ``pidfd_open`` y paso de descriptores.
    """
    return (
        sys.platform.startswith("linux")
        and hasattr(os, "fork") and hasattr(os, "pidfd_open")
        and hasattr(socket, "send_fds") and hasattr(socket, "SOCK_SEQPACKET")
    )


def _leerMensaje(conexion: socket.socket) -> dict[str, Any]:
    """Lee un mensaje JSON del servidor.

    Raises:
        TimeoutError: Si no llega a tiempo.
        ConnectionError: Si el servidor cerro el socket o el mensaje no es un objeto JSON.
    """
    datos = conexion.recv(MAX_BYTES_MENSAJE)
    if not datos:
        raise ConnectionError("el servidor de fork cerro la conexion")
    try:
        mensaje = json.loads(datos)
    except ValueError as error:
        raise ConnectionError(f"mensaje ilegible del servidor de fork: {datos[:64]!r}") from error
    if not isinstance(mensaje, dict):
        raise ConnectionError(f"mensaje sin la forma esperada: {datos[:64]!r}")
    return mensaje


def _matarGrupo(pid: int) -> None:
    """Mata el grupo de un hijo que sigue vivo: el hijo y lo que haya lanzado (exiftool).

    Solo se llama antes de que el servidor recoja al hijo, asi que el PID sigue siendo suyo.
    """
    try:
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        # el hijo aun no habia hecho setsid o ya habia terminado
        pass
    except PermissionError:
        logger.warning("No se pudo matar el grupo %s del sandbox (ya no es nuestro)", pid)


def _escribirPeticion(descriptor: int, peticion: bytes, limite: float, herramienta: str, plazoSegundos: int) -> None:
    """Escribe la peticion en la tuberia del hijo sin pasarse del plazo y la cierra.

    Por tuberia y no en un fichero en memoria: la peticion puede ocupar cientos de MB y asi no
    se duplica.

    Raises:
        subprocess.TimeoutExpired: Si el hijo no la lee antes del plazo.
    """
    try:
        os.set_blocking(descriptor, False)
        vista = memoryview(peticion)
        posicion = 0
        with selectors.DefaultSelector() as selector:
            selector.register(descriptor, selectors.EVENT_WRITE)
            while posicion < len(vista):
                restante = limite - time.monotonic()
                if restante <= 0 or not selector.select(restante):
                    raise subprocess.TimeoutExpired(herramienta, plazoSegundos)
                try:
                    posicion += os.write(descriptor, vista[posicion:posicion + BYTES_POR_ESCRITURA])
                except BlockingIOError:
                    continue
                except BrokenPipeError:
                    # el hijo termino sin leerla entera (rechazo o aislamiento): manda su respuesta
                    return
    finally:
        os.close(descriptor)


class ServidorFork:
    """Arranca, usa y para el servidor de fork. Seguro entre hilos.

    Args:
        entorno: Devuelve las variables de entorno del servidor (sin secretos).
        lanzar: Crea el proceso; inyectable para los tests.
    """

    def __init__(self, entorno: Callable[[], dict[str, str]], lanzar: Callable[..., subprocess.Popen] = subprocess.Popen) -> None:
        self._entorno = entorno
        self._lanzar = lanzar
        # nunca se mantiene durante una espera larga: como mucho, un envio con plazo corto
        self._cerrojo = threading.Lock()
        self._proceso: subprocess.Popen | None = None
        self._canal: socket.socket | None = None
        self._herramientas: frozenset[str] = frozenset()
        self._memoriaBaseMb = 0
        self._reintentarDesde = 0.0
        self._arrancando = False
        # cambia en cada detener(): un arranque que termine despues no debe quedarse
        self._generacion = 0
        # servidores parados o descartados que aun no se han recogido
        self._retirados: list[subprocess.Popen] = []

    def ejecutar(
        self, orden: Orden, peticion: bytes, salida: IO[bytes], diagnostico: IO[bytes], plazoSegundos: int,
        avisarHijo: Callable[[int | None], None] | None = None,
    ) -> int:
        """Ejecuta una orden en un hijo del servidor y espera a que termine.

        Args:
            orden: Herramienta, limites y directorio temporal. A ``memoriaMb`` se le suma la
                memoria que el hijo hereda ya ocupada por las bibliotecas.
            peticion: Mensaje que el hijo leera por su entrada estandar.
            salida: Fichero donde el hijo escribe la respuesta.
            diagnostico: Fichero de su salida de error.
            plazoSegundos: Segundos tras los que se mata el hijo.
            avisarHijo: Recibe el PID del hijo en cuanto existe (el panel Dev lo apunta para
                poder matarlo) y None cuando ya no se debe tocar ese PID.

        Returns:
            Codigo de salida del hijo; -1 si el servidor murio antes de darlo.

        Raises:
            ServidorForkNoDisponible: Si el hijo no llego a crearse.
            subprocess.TimeoutExpired: Si supera el plazo.
        """
        canal, memoriaBaseMb = self._canalPara(orden.herramienta)
        orden = orden._replace(memoriaMb=orden.memoriaMb + memoriaBaseMb)
        limite = time.monotonic() + plazoSegundos
        lectura, escritura = os.pipe()
        try:
            respuesta = self._enviar(canal, orden, lectura, salida, diagnostico)
        except BaseException:
            os.close(escritura)
            raise
        finally:
            os.close(lectura)
        with respuesta:
            try:
                pid = self._esperarPid(respuesta, canal)
            except BaseException:
                os.close(escritura)
                raise
            if avisarHijo is not None:
                avisarHijo(pid)
            try:
                _escribirPeticion(escritura, peticion, limite, orden.herramienta, plazoSegundos)
                estado = self._esperarEstado(respuesta, canal, limite, orden.herramienta, plazoSegundos)
            except BaseException:
                _matarGrupo(pid)
                raise
            finally:
                # con el estado el servidor ya recogio al hijo y su PID puede ser de otro
                if avisarHijo is not None:
                    avisarHijo(None)
        if estado is None:
            # el servidor murio: el hijo muere con el (PDEATHSIG), lo que lanzo quiza no
            _matarGrupo(pid)
            return -1
        # con el estado, el servidor ya mato el grupo y recogio al hijo: no se toca el PID
        try:
            return os.waitstatus_to_exitcode(estado)
        except ValueError:
            return -1

    def estado(self) -> dict[str, Any]:
        """Resumen para el panel Dev, sin arrancar nada.

        Returns:
            ``{"enMarcha", "pid", "herramientas", "memoriaBaseMb", "arrancando", "retirados"}``.
        """
        with self._cerrojo:
            enMarcha = self._proceso is not None and self._proceso.poll() is None
            return {
                "enMarcha": enMarcha,
                "pid": self._proceso.pid if enMarcha else None,
                "herramientas": sorted(self._herramientas) if enMarcha else [],
                "memoriaBaseMb": self._memoriaBaseMb if enMarcha else 0,
                "arrancando": self._arrancando,
                "retirados": sum(1 for proceso in self._retirados if proceso.poll() is None),
            }

    def detener(self) -> None:
        """Para el servidor sin cortar los analisis en curso.

        Deja de recibir ordenes, termina cuando acaban los hijos que tenga y la siguiente
        orden arranca uno nuevo con el codigo de disco.
        """
        with self._cerrojo:
            self._generacion += 1
            self._retirar(matar=False)
            self._reintentarDesde = 0.0

    def _canalPara(self, herramienta: str) -> tuple[socket.socket, int]:
        with self._cerrojo:
            self._retirados = [proceso for proceso in self._retirados if proceso.poll() is None]
            if self._proceso is not None and self._proceso.poll() is None:
                if herramienta not in self._herramientas:
                    raise ServidorForkNoDisponible(f"{herramienta} no esta precargada en el servidor")
                return self._canal, self._memoriaBaseMb
            if self._proceso is not None:
                logger.warning("El servidor de fork del sandbox termino (codigo %s); se relanza", self._proceso.returncode)
                self._retirar(matar=True)
            if self._arrancando:
                raise ServidorForkNoDisponible("arrancando")
            if time.monotonic() < self._reintentarDesde:
                raise ServidorForkNoDisponible("en espera tras un fallo de arranque")
            self._arrancando = True
            generacion = self._generacion
        try:
            proceso, canal, herramientas, memoriaBaseMb = self._arrancar()
        except (OSError, ServidorForkNoDisponible) as error:
            with self._cerrojo:
                self._arrancando = False
                self._reintentarDesde = time.monotonic() + ESPERA_TRAS_FALLO_SEGUNDOS
            logger.error("No arranca el servidor de fork del sandbox (%s); se usan procesos nuevos", error)
            raise ServidorForkNoDisponible(str(error)) from error
        with self._cerrojo:
            self._arrancando = False
            self._proceso, self._canal = proceso, canal
            self._herramientas, self._memoriaBaseMb = herramientas, memoriaBaseMb
            if self._generacion != generacion:
                # se pidio detener mientras arrancaba: este ya tiene el codigo anterior
                self._retirar(matar=False)
                raise ServidorForkNoDisponible("detenido mientras arrancaba")
        if herramienta not in herramientas:
            raise ServidorForkNoDisponible(f"{herramienta} no esta precargada en el servidor")
        return canal, memoriaBaseMb

    def _arrancar(self) -> tuple[subprocess.Popen, socket.socket, frozenset[str], int]:
        inicio = time.perf_counter()
        local, remoto = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        proceso = None
        try:
            # sesion propia: un Ctrl+C en la consola de desarrollo no le llega. Termina solo
            # cuando la aplicacion cierra el canal, tambien si muere sin avisar
            proceso = self._lanzar(
                [sys.executable, "-I", RUTA_SERVIDOR, str(remoto.fileno())],
                pass_fds=(remoto.fileno(),), stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                env=self._entorno(), cwd="/", start_new_session=True,
            )
            remoto.close()
            local.settimeout(PLAZO_ARRANQUE_SEGUNDOS)
            try:
                saludo = local.recv(MAX_BYTES_LISTO)
            except TimeoutError as error:
                raise ServidorForkNoDisponible(f"no respondio en {PLAZO_ARRANQUE_SEGUNDOS} s") from error
            if not saludo:
                raise ServidorForkNoDisponible("termino al arrancar (el motivo esta en su salida de error)")
            try:
                herramientas, memoriaBaseMb = interpretarListo(saludo)
            except ValueError as error:
                raise ServidorForkNoDisponible(str(error)) from error
        except BaseException:
            local.close()
            remoto.close()
            if proceso is not None:
                proceso.kill()
                # se arranca sin el cerrojo; la lista la comparten todos los hilos
                with self._cerrojo:
                    self._retirados.append(proceso)
            raise
        # los envios llevan plazo: con el cerrojo tomado, un servidor atascado no puede
        # bloquear a todos los hilos
        local.settimeout(PLAZO_SERVIDOR_SEGUNDOS)
        logger.info(
            "Servidor de fork del sandbox listo en %.0f ms (%s herramientas, %s MB de base)",
            (time.perf_counter() - inicio) * 1000, len(herramientas), memoriaBaseMb,
        )
        return proceso, local, herramientas, memoriaBaseMb

    def _enviar(self, canal: socket.socket, orden: Orden, lectura: int, salida: IO[bytes], diagnostico: IO[bytes]) -> socket.socket:
        local, remoto = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        try:
            # con el cerrojo: otro hilo no puede cerrar el canal (ni reutilizarse su numero)
            # mientras se envia
            with self._cerrojo:
                if self._canal is not canal:
                    raise ServidorForkNoDisponible("el servidor se sustituyo")
                socket.send_fds(canal, [codificarOrden(orden)], [lectura, salida.fileno(), diagnostico.fileno(), remoto.fileno()])
        except TimeoutError as error:
            local.close()
            self._descartar(canal, "no acepta ordenes")
            raise ServidorForkNoDisponible("no acepta ordenes") from error
        except OSError as error:
            local.close()
            self._descartarSiCaido(canal, f"no se pudo enviar la orden: {error}")
            raise ServidorForkNoDisponible(str(error)) from error
        except ServidorForkNoDisponible:
            local.close()
            raise
        finally:
            remoto.close()
        return local

    def _esperarPid(self, respuesta: socket.socket, canal: socket.socket) -> int:
        respuesta.settimeout(PLAZO_SERVIDOR_SEGUNDOS)
        try:
            mensaje = _leerMensaje(respuesta)
        except TimeoutError as error:
            self._descartar(canal, f"no dio el PID en {PLAZO_SERVIDOR_SEGUNDOS} s")
            raise ServidorForkNoDisponible("sin PID") from error
        except (OSError, ConnectionError) as error:
            self._descartarSiCaido(canal, f"sin PID del hijo: {error}")
            raise ServidorForkNoDisponible(str(error)) from error
        if "error" in mensaje:
            # rechazo de una orden concreta: el servidor sigue sano
            logger.warning("El servidor de fork rechazo la orden: %s", mensaje["error"])
            raise ServidorForkNoDisponible(str(mensaje["error"]))
        pid = mensaje.get("pid")
        if type(pid) is not int or pid <= 1:
            self._descartar(canal, f"PID imposible: {pid!r}")
            raise ServidorForkNoDisponible(f"PID imposible: {pid!r}")
        return pid

    def _esperarEstado(self, respuesta: socket.socket, canal: socket.socket, limite: float, herramienta: str, plazoSegundos: int) -> int | None:
        """Espera el estado del hijo; None si el servidor murio antes de darlo."""
        restante = limite - time.monotonic()
        if restante <= 0:
            raise subprocess.TimeoutExpired(herramienta, plazoSegundos)
        respuesta.settimeout(restante)
        try:
            mensaje = _leerMensaje(respuesta)
        except TimeoutError:
            raise subprocess.TimeoutExpired(herramienta, plazoSegundos)
        except (OSError, ConnectionError) as error:
            # el hijo pudo terminar bien: lo decide la respuesta que haya dejado en el fichero
            self._descartarSiCaido(canal, f"sin estado del hijo: {error}")
            return None
        estado = mensaje.get("estado")
        if type(estado) is not int:
            logger.warning("Estado imposible del servidor de fork: %r", mensaje)
            return None
        return estado

    def _descartar(self, canal: socket.socket, motivo: str) -> None:
        """Mata el servidor: no contesta o contesta basura."""
        with self._cerrojo:
            # otro hilo puede haberlo relanzado ya: solo se para el que fallo
            if self._canal is canal:
                logger.warning("Servidor de fork del sandbox descartado: %s", motivo)
                self._retirar(matar=True)

    def _descartarSiCaido(self, canal: socket.socket, motivo: str) -> None:
        """Retira el servidor solo si ha muerto; un fallo local de una peticion no lo toca."""
        with self._cerrojo:
            if self._canal is canal and self._proceso is not None and self._proceso.poll() is not None:
                logger.warning("Servidor de fork del sandbox caido (codigo %s): %s", self._proceso.returncode, motivo)
                self._retirar(matar=True)

    def _retirar(self, matar: bool) -> None:
        """Cierra el canal y deja el proceso para recogerlo despues. Con el cerrojo tomado.

        Args:
            matar: True para matarlo ya (con sus hijos, por PDEATHSIG); False para que termine
                cuando acaben los analisis en curso.
        """
        if self._canal is not None:
            self._canal.close()
            self._canal = None
        proceso, self._proceso = self._proceso, None
        self._herramientas = frozenset()
        if proceso is None:
            return
        if matar and proceso.poll() is None:
            proceso.kill()
        # sin wait aqui: con el cerrojo tomado bloquearia a todos los hilos
        self._retirados.append(proceso)
