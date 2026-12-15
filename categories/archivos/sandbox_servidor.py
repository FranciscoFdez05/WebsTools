"""Servidor que crea con fork los procesos aislados del sandbox (solo Linux).

Arrancar ``python -I sandbox_proceso.py`` e importar Pillow, pypdf, oletools o libmagic cuesta
entre 200 y 500 ms por peticion, aunque el analisis dure milisegundos. Este proceso carga todo
eso una vez y, por cada orden, hace ``fork``: el hijo nace con las bibliotecas en memoria y
sigue exactamente el camino de siempre (``sandbox_proceso.atender``): limites de recursos,
Landlock y seccomp antes de leer el primer byte del usuario.

Garantias que mantiene:

- **Nunca lee datos del usuario.** Solo recibe ordenes de la aplicacion (herramienta, limites,
  directorio) y los descriptores de la peticion y de las salidas, que pasa al hijo sin abrirlos.
- **Un solo hilo.** ``fork`` desde un proceso con hilos puede heredar cerrojos tomados, y
  Landlock y seccomp exigen un unico hilo en el hijo: si al arrancar hay mas, se niega a servir.
- **Hijos de un solo uso.** Cada hijo atiende una orden y termina; nada pasa de un analisis a
  otro. Al nacer cierra todo descriptor heredado (el canal de control y las respuestas de los
  demas hijos), se pone en su propio grupo de procesos y pide al kernel morir si muere el
  servidor, para no quedar huerfano sin plazo.
- **El PID y el estado los da el servidor**, no el hijo: un hijo comprometido no puede hacer
  que la aplicacion mate un proceso ajeno. Al terminar el hijo, el servidor mata su grupo antes
  de recogerlo: el lider sigue siendo zombi y su PID no se puede haber reutilizado.

Coste asumido: todos los hijos comparten la disposicion de memoria (ASLR) del servidor, asi que
una fuga de direcciones en un analisis sirve para el siguiente. Las barreras del kernel no
dependen de ello.

Protocolo, sobre un ``socketpair`` ``SOCK_SEQPACKET`` heredado (su numero es el argumento):

1. El servidor envia ``{"listo": [herramientas], "memoriaBaseMb": n}`` cuando ha cargado todo:
   las herramientas que si pudo precargar y la memoria virtual que ya ocupa, que hereda cada hijo.
2. Cada orden es un JSON (``codificarOrden``) con cuatro descriptores adjuntos: peticion (el
   extremo de lectura de una tuberia), salida, diagnostico y un socket de respuesta propio.
3. Por ese socket el servidor responde ``{"pid": n}`` tras el fork y ``{"estado": n}`` (el de
   ``waitpid``) cuando el hijo termina, o ``{"error": texto}`` si no pudo atender la orden.

Si la aplicacion cierra el canal, el servidor deja de aceptar ordenes, espera a los hijos en
curso y termina.
"""

import ctypes
import json
import logging
import math
import os
import selectors
import signal
import socket
import sys
import tempfile
import traceback
from collections.abc import Container, Sequence
from typing import Any, NamedTuple

logger = logging.getLogger("sandbox_servidor")

RAIZ_PROYECTO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
MAX_BYTES_ORDEN = 4096
MAX_BYTES_LISTO = 4096
DESCRIPTORES_POR_ORDEN = 4
PR_SET_PDEATHSIG = 1


class Orden(NamedTuple):
    """Lo que la aplicacion pide al servidor para un analisis."""

    herramienta: str
    memoriaMb: int
    segundosCpu: int
    exigirAislamiento: bool
    directorio: str


# type() exacto y no isinstance: True no debe colarse como entero ni 1 como booleano
_TIPOS_ORDEN = dict(Orden.__annotations__)


def codificarOrden(orden: Orden) -> bytes:
    """Serializa una orden para el canal de control.

    Args:
        orden: La orden.

    Returns:
        El JSON de la orden.
    """
    return json.dumps(orden._asdict()).encode("utf-8")


def interpretarOrden(datos: bytes, herramientas: Container[str]) -> Orden:
    """Valida una orden recibida por el canal de control.

    La envia la aplicacion, no el usuario, pero un error aqui acabaria en un fork con
    argumentos imprevistos: se comprueba todo.

    Args:
        datos: El mensaje recibido.
        herramientas: Nombres de herramienta admitidos.

    Returns:
        La orden.

    Raises:
        ValueError: Si el mensaje no es una orden valida.
    """
    try:
        campos = json.loads(datos)
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"orden ilegible: {error}") from error
    if not isinstance(campos, dict) or campos.keys() != _TIPOS_ORDEN.keys():
        raise ValueError("orden sin los campos esperados")
    for nombre, tipo in _TIPOS_ORDEN.items():
        if type(campos[nombre]) is not tipo:
            raise ValueError(f"campo {nombre} con tipo incorrecto")
    orden = Orden(**campos)
    if orden.herramienta not in herramientas:
        raise ValueError(f"herramienta no disponible en el servidor: {orden.herramienta}")
    if orden.memoriaMb <= 0 or orden.segundosCpu <= 0 or not os.path.isabs(orden.directorio):
        raise ValueError("limites o directorio no validos")
    return orden


def codificarListo(herramientas: Sequence[str], memoriaBaseMb: int) -> bytes:
    """Mensaje con el que el servidor anuncia que esta listo.

    Args:
        herramientas: Herramientas precargadas, las unicas que atendera.
        memoriaBaseMb: Memoria virtual que ya ocupa y que hereda cada hijo.

    Returns:
        El JSON del mensaje.
    """
    return json.dumps({"listo": sorted(herramientas), "memoriaBaseMb": memoriaBaseMb}).encode("utf-8")


def interpretarListo(datos: bytes) -> tuple[frozenset[str], int]:
    """Valida el mensaje de arranque del servidor.

    Args:
        datos: Lo recibido por el canal de control.

    Returns:
        Las herramientas que atiende y la memoria base en MB.

    Raises:
        ValueError: Si no es un mensaje de arranque valido.
    """
    try:
        campos = json.loads(datos)
    except (ValueError, UnicodeDecodeError) as error:
        raise ValueError(f"saludo ilegible: {datos[:64]!r}") from error
    herramientas = campos.get("listo") if isinstance(campos, dict) else None
    memoriaBaseMb = campos.get("memoriaBaseMb") if isinstance(campos, dict) else None
    if not isinstance(herramientas, list) or not all(isinstance(nombre, str) for nombre in herramientas):
        raise ValueError("saludo sin la lista de herramientas")
    if type(memoriaBaseMb) is not int or memoriaBaseMb < 0:
        raise ValueError("saludo sin la memoria base")
    return frozenset(herramientas), memoriaBaseMb


class _Encargo(NamedTuple):
    pid: int
    pidfd: int
    respuesta: socket.socket


def _cerrarDescriptores(descriptores: Sequence[int]) -> None:
    for descriptor in descriptores:
        os.close(descriptor)


def _responder(respuesta: socket.socket, **campos: Any) -> None:
    try:
        respuesta.send(json.dumps(campos).encode("utf-8"))
    except OSError:
        # la aplicacion ya no espera (plazo agotado o reinicio): no hay a quien avisar
        pass


def _morirConElServidor(pidServidor: int) -> None:
    """Pide al kernel matar a este hijo si muere el servidor.

    Sin esto, un servidor descartado o un worker de gunicorn reciclado dejarian hijos vivos sin
    plazo: RLIMIT_CPU no cuenta el tiempo bloqueado.
    """
    libc = ctypes.CDLL(None, use_errno=True)
    # prctl es variadica: sin c_ulong, ctypes pasaria enteros de 32 bits
    argumentos = (ctypes.c_ulong(valor) for valor in (signal.SIGKILL, 0, 0, 0))
    if libc.prctl(ctypes.c_int(PR_SET_PDEATHSIG), *argumentos) != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_PDEATHSIG)")
    # el servidor pudo morir entre el fork y el prctl: entonces ya no llegaria la senal
    if os.getppid() != pidServidor:
        os._exit(1)


def _ejecutarHijo(orden: Orden, descriptores: Sequence[int], pidServidor: int) -> None:
    """Cuerpo del hijo: nunca vuelve al bucle del servidor."""
    codigo = 1
    try:
        _morirConElServidor(pidServidor)
        # grupo propio: se mata entero, con lo que el hijo haya lanzado (exiftool)
        os.setsid()
        peticion, salida, diagnostico, _ = descriptores
        os.dup2(peticion, 0)
        os.dup2(salida, 1)
        os.dup2(diagnostico, 2)
        # el canal de control, el epoll y las respuestas de los demas hijos: un hijo
        # comprometido podria mandar por ellas un PID falso a otra peticion
        os.closerange(3, os.sysconf("SC_OPEN_MAX"))
        os.chdir(orden.directorio)
        for nombre in ("TMPDIR", "TEMP", "TMP", "HOME"):
            os.environ[nombre] = orden.directorio
        # tempfile guarda el directorio que calculo en el servidor
        tempfile.tempdir = None

        from categories.archivos.sandbox_proceso import atender

        atender(orden.herramienta, orden.memoriaMb, orden.segundosCpu, orden.exigirAislamiento)
        codigo = 0
    except BaseException:
        # atender ya responde los errores de la herramienta; esto es un fallo del propio hijo y
        # va al diagnostico, que la aplicacion registra
        traceback.print_exc()
    finally:
        sys.stderr.flush()
        # _exit: ni finalizadores ni manejadores atexit heredados del servidor
        os._exit(codigo)


def _crearHijo(orden: Orden, descriptores: Sequence[int], respuesta: socket.socket, selector: selectors.BaseSelector) -> None:
    pidServidor = os.getpid()
    try:
        pid = os.fork()
    except OSError as error:
        logger.error("fork fallido: %s", error)
        _responder(respuesta, error=f"fork fallido: {error}")
        respuesta.close()
        return
    if pid == 0:
        _ejecutarHijo(orden, descriptores, pidServidor)
    try:
        # sobre un hijo ya terminado tambien vale: sigue zombi hasta el waitpid
        pidfd = os.pidfd_open(pid)
    except OSError as error:
        # sin pidfd no se sabria cuando termina: se corta ahora, antes de que nadie lo espere
        logger.error("pidfd_open fallido para %s: %s", pid, error)
        _matarHijo(pid)
        os.waitpid(pid, 0)
        _responder(respuesta, error=f"pidfd_open fallido: {error}")
        respuesta.close()
        return
    _responder(respuesta, pid=pid)
    selector.register(pidfd, selectors.EVENT_READ, _Encargo(pid, pidfd, respuesta))


def _matarHijo(pid: int) -> None:
    try:
        # si ya hizo setsid, con lo que haya lanzado
        os.killpg(pid, signal.SIGKILL)
    except ProcessLookupError:
        # aun no tenia grupo propio
        os.kill(pid, signal.SIGKILL)


def _atenderOrden(control: socket.socket, selector: selectors.BaseSelector, herramientas: Container[str]) -> bool:
    """Recibe una orden y crea su hijo.

    Returns:
        False si la aplicacion ha cerrado el canal y no llegaran mas ordenes.
    """
    try:
        datos, descriptores, _, _ = socket.recv_fds(control, MAX_BYTES_ORDEN, DESCRIPTORES_POR_ORDEN)
    except OSError as error:
        logger.error("canal de control roto: %s", error)
        return False
    if not datos and not descriptores:
        return False
    if len(descriptores) != DESCRIPTORES_POR_ORDEN:
        logger.error("orden con %s descriptores en vez de %s", len(descriptores), DESCRIPTORES_POR_ORDEN)
        _cerrarDescriptores(descriptores)
        return True
    try:
        # desde aqui el objeto socket es dueno del cuarto descriptor
        respuesta = socket.socket(fileno=descriptores[3])
    except OSError as error:
        logger.error("el cuarto descriptor no es un socket: %s", error)
        _cerrarDescriptores(descriptores)
        return True
    try:
        orden = interpretarOrden(datos, herramientas)
    except ValueError as error:
        # se responde en vez de cerrar: la aplicacion usa un proceso nuevo sin dar el servidor
        # por roto
        logger.warning("orden rechazada: %s", error)
        _responder(respuesta, error=str(error))
        respuesta.close()
        _cerrarDescriptores(descriptores[:3])
        return True
    try:
        _crearHijo(orden, descriptores, respuesta, selector)
    finally:
        _cerrarDescriptores(descriptores[:3])
    return True


def _recogerHijo(selector: selectors.BaseSelector, encargo: _Encargo) -> None:
    selector.unregister(encargo.pidfd)
    try:
        # con el lider aun zombi el grupo no puede haber cambiado de dueno: se matan aqui los
        # descendientes que queden (exiftool) sin riesgo de alcanzar un PID reutilizado
        os.killpg(encargo.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    _, estado = os.waitpid(encargo.pid, 0)
    os.close(encargo.pidfd)
    with encargo.respuesta:
        _responder(encargo.respuesta, estado=estado)


def servir(control: socket.socket, herramientas: Container[str]) -> None:
    """Atiende ordenes y recoge hijos hasta que la aplicacion cierre el canal y no queden hijos.

    Args:
        control: Extremo del servidor del canal de control.
        herramientas: Nombres de herramienta admitidos.
    """
    with selectors.DefaultSelector() as selector:
        selector.register(control, selectors.EVENT_READ, None)
        while selector.get_map():
            for clave, _ in selector.select():
                if clave.data is not None:
                    _recogerHijo(selector, clave.data)
                elif not _atenderOrden(control, selector, herramientas):
                    # parada ordenada: los analisis en curso terminan y se responden
                    selector.unregister(control)


def _precargar() -> list[str]:
    """Carga lo que usaran los hijos para que no lo pague cada analisis.

    Una herramienta que no carga no impide servir las demas: queda fuera y la aplicacion la
    manda a un proceso nuevo.

    Returns:
        Nombres de las herramientas precargadas.
    """
    from categories.archivos import sandbox_proceso

    precargadas = []
    for nombre, herramienta in sandbox_proceso.HERRAMIENTAS.items():
        try:
            sandbox_proceso.cargarHerramienta(herramienta)
        except Exception:
            logger.exception("%s no se pudo precargar; ira a un proceso nuevo", nombre)
            continue
        precargadas.append(nombre)
    _calentarMagic()
    try:
        from PIL import Image

        # registra los formatos de imagen, que Pillow importaria en cada hijo al abrir la primera
        Image.init()
    except Exception:
        logger.exception("Pillow no se pudo precalentar; cada hijo cargara sus formatos")
    return precargadas


def _calentarMagic() -> None:
    from categories.archivos import logic

    magic = logic._cargarMagic()
    if magic is None:
        return
    # la primera consulta lee la base de firmas de disco; asi la heredan ya leida. Es una
    # optimizacion: si falla, cada hijo la leera por su cuenta como antes
    try:
        magic.from_buffer(b"x", mime=True)
        magic.from_buffer(b"x")
    except Exception:
        logger.exception("libmagic no precargada")


def _memoriaVirtualMb() -> int:
    with open("/proc/self/status", encoding="ascii") as estado:
        for linea in estado:
            if linea.startswith("VmSize:"):
                # en kB, redondeado hacia arriba
                return math.ceil(int(linea.split()[1]) / 1024)
    raise RuntimeError("/proc/self/status sin VmSize")


def _comprobarSistema() -> None:
    """Falla al arrancar, y no a mitad de una orden, si falta algo que el servidor necesita."""
    # un perfil seccomp antiguo de Docker puede bloquearlo aunque el kernel lo tenga
    os.close(os.pidfd_open(os.getpid()))
    hilos = len(os.listdir("/proc/self/task"))
    if hilos != 1:
        # alguna biblioteca ha abierto un hilo: hacer fork asi no es seguro
        raise RuntimeError(f"{hilos} hilos tras la precarga")


def main() -> None:
    """Carga las bibliotecas, avisa a la aplicacion y atiende ordenes."""
    # a la salida de error de la aplicacion (los logs de Docker); los hijos la redirigen
    logging.basicConfig(level=logging.INFO, format="sandbox_servidor %(levelname)s: %(message)s", stream=sys.stderr)
    control = socket.socket(fileno=int(sys.argv[1]))
    # python -I no mete el proyecto en sys.path. Al final, para que nunca tape a la
    # biblioteca estandar ni a las dependencias
    sys.path.append(RAIZ_PROYECTO)
    herramientas = _precargar()
    try:
        _comprobarSistema()
        memoriaBaseMb = _memoriaVirtualMb()
    except (OSError, RuntimeError) as error:
        logger.error("no se puede servir: %s", error)
        sys.exit(1)
    control.send(codificarListo(herramientas, memoriaBaseMb))
    servir(control, frozenset(herramientas))


if __name__ == "__main__":
    main()
