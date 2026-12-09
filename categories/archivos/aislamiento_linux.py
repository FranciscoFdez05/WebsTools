"""Aislamiento del proceso que lee archivos subidos, impuesto por el kernel de Linux.

``sandbox_proceso.py`` llama a ``aislar`` antes de leer el primer byte del archivo. Desde ese
momento, aunque un archivo manipulado consiga ejecutar codigo dentro del proceso:

- Landlock solo le deja leer las bibliotecas del sistema y escribir en su directorio temporal:
  ni ``.env``, ni ``data/``, ni ``/proc`` (donde esta el entorno de la aplicacion).
- seccomp le quita la red, la depuracion de otros procesos, los namespaces y, salvo que la
  herramienta lo necesite, la creacion de procesos.

Ninguno de los dos se puede deshacer, se heredan y no exigen root ni capacidades: funcionan en
un contenedor de Docker sin debilitarlo. Se llaman con ctypes porque la biblioteca estandar no
los expone y asi no hace falta ninguna dependencia.

Los numeros y estructuras salen de ``linux/landlock.h``, ``linux/seccomp.h``, ``linux/filter.h``
y de las tablas de llamadas al sistema del kernel.
"""

import ctypes
import errno
import os
import platform
import struct
import sys
from collections.abc import Iterable
from typing import NamedTuple

PR_SET_NO_NEW_PRIVS = 38

# --- Landlock (mismos numeros de llamada en todas las arquitecturas) -----------------------
SYS_LANDLOCK_CREATE_RULESET = 444
SYS_LANDLOCK_ADD_RULE = 445
SYS_LANDLOCK_RESTRICT_SELF = 446
LANDLOCK_CREATE_RULESET_VERSION = 1
LANDLOCK_RULE_PATH_BENEATH = 1

FS_EJECUTAR = 1 << 0
FS_ESCRIBIR = 1 << 1
FS_LEER_FICHERO = 1 << 2
FS_LEER_DIRECTORIO = 1 << 3
FS_BORRAR_DIRECTORIO = 1 << 4
FS_BORRAR_FICHERO = 1 << 5
FS_CREAR_DIRECTORIO = 1 << 7
FS_CREAR_FICHERO = 1 << 8
FS_TRUNCAR = 1 << 14

# derechos de disco que conoce cada version de la ABI: se prohiben todos los que existan y se
# conceden solo los de las reglas. Pedir uno que el kernel no conoce devuelve EINVAL
DERECHOS_FS_POR_ABI = ((1, (1 << 13) - 1), (2, 1 << 13), (3, 1 << 14), (5, 1 << 15))
ABI_CON_RED = 4
ABI_CON_AMBITO = 6
RED_TCP = 0b11
AMBITO_SOCKETS_ABSTRACTOS_Y_SENIALES = 0b11

DERECHOS_LECTURA = FS_LEER_FICHERO | FS_LEER_DIRECTORIO
# sin FS_EJECUTAR: no puede lanzar un binario que el mismo haya escrito
DERECHOS_TEMPORAL = (
    DERECHOS_LECTURA | FS_ESCRIBIR | FS_TRUNCAR | FS_CREAR_FICHERO | FS_CREAR_DIRECTORIO
    | FS_BORRAR_FICHERO | FS_BORRAR_DIRECTORIO
)
# los unicos derechos que admite una regla sobre algo que no es un directorio
DERECHOS_DE_FICHERO = FS_EJECUTAR | FS_ESCRIBIR | FS_LEER_FICHERO | FS_TRUNCAR

RUTAS_SISTEMA = ("/usr", "/lib", "/lib64", "/bin")
# de /etc, solo lo que usan el enlazador, libmagic, perl (exiftool), OpenSSL y la hora local
RUTAS_LECTURA = (
    "/etc/ld.so.cache", "/etc/ld.so.preload", "/etc/magic", "/etc/magic.mime", "/etc/perl",
    "/etc/ssl/openssl.cnf", "/etc/localtime", "/dev/urandom", "/dev/random",
)
RUTA_NULA = "/dev/null"

# --- seccomp ------------------------------------------------------------------------------
SECCOMP_SET_MODE_FILTER = 1
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_ALLOW = 0x7FFF0000

BPF_CARGAR = 0x20  # BPF_LD | BPF_W | BPF_ABS
BPF_SALTAR_SI_IGUAL = 0x15  # BPF_JMP | BPF_JEQ | BPF_K
BPF_SALTAR_SI_MAYOR_O_IGUAL = 0x35  # BPF_JMP | BPF_JGE | BPF_K
BPF_SALTAR_SI_BITS = 0x45  # BPF_JMP | BPF_JSET | BPF_K
BPF_DEVOLVER = 0x06  # BPF_RET | BPF_K

# desplazamientos en struct seccomp_data; args[0] es de 64 bits en little endian y los valores
# que se miran (un PID, unas banderas) caben en la mitad baja
DESPLAZAMIENTO_LLAMADA = 0
DESPLAZAMIENTO_ARQUITECTURA = 4
DESPLAZAMIENTO_ARGUMENTO_0 = 16

CLONE_THREAD = 0x00010000
# CLONE_NEWNS, NEWCGROUP, NEWUTS, NEWIPC, NEWUSER, NEWPID y NEWNET
CLONE_NAMESPACES = 0x7E020000
# la ABI x32 usa la misma arquitectura que x86_64 con este bit en el numero de llamada: sin
# rechazarla seria una segunda puerta a todo lo prohibido
BIT_X32 = 0x40000000


class Arquitectura(NamedTuple):
    """Lo que cambia entre procesadores: su identificador de auditoria y sus numeros."""

    identificador: int
    llamadas: dict[str, int]


# iguales en todas las arquitecturas desde Linux 5.x
_LLAMADAS_COMUNES = {
    "pidfd_send_signal": 424, "io_uring_setup": 425, "io_uring_enter": 426, "io_uring_register": 427,
    "open_tree": 428, "move_mount": 429, "fsopen": 430, "fsmount": 432, "pidfd_open": 434,
    "clone3": 435, "pidfd_getfd": 438, "process_madvise": 440, "mount_setattr": 442,
    "process_mrelease": 448, "fchmodat2": 452, "setxattrat": 463, "removexattrat": 466,
}

ARQUITECTURAS = {
    "x86_64": Arquitectura(0xC000003E, _LLAMADAS_COMUNES | {
        "seccomp": 317,
        "socket": 41, "ptrace": 101, "process_vm_readv": 310, "process_vm_writev": 311, "kcmp": 312,
        "bpf": 321, "perf_event_open": 298, "userfaultfd": 323,
        "add_key": 248, "request_key": 249, "keyctl": 250,
        "mount": 165, "umount2": 166, "pivot_root": 155, "chroot": 161, "unshare": 272, "setns": 308,
        "init_module": 175, "finit_module": 313, "delete_module": 176, "kexec_load": 246, "kexec_file_load": 320,
        "open_by_handle_at": 304, "personality": 135, "setsid": 112, "setpgid": 109,
        "truncate": 76, "chmod": 90, "fchmodat": 268, "chown": 92, "lchown": 94, "fchownat": 260,
        "fchmod": 91, "fchown": 93, "fsetxattr": 190, "fremovexattr": 199,
        "setxattr": 188, "lsetxattr": 189, "removexattr": 197, "lremovexattr": 198,
        "shmget": 29, "semget": 64, "msgget": 68, "mq_open": 240,
        "setpriority": 141, "sched_setparam": 142, "sched_setscheduler": 144, "sched_setaffinity": 203,
        "sched_setattr": 314, "ioprio_set": 251, "migrate_pages": 256, "move_pages": 279,
        "rt_sigqueueinfo": 129, "rt_tgsigqueueinfo": 297, "tkill": 200, "tgkill": 234, "kill": 62,
        "prlimit64": 302, "clone": 56, "fork": 57, "vfork": 58, "execve": 59, "execveat": 322,
    }),
    "aarch64": Arquitectura(0xC00000B7, _LLAMADAS_COMUNES | {
        "seccomp": 277,
        "socket": 198, "ptrace": 117, "process_vm_readv": 270, "process_vm_writev": 271, "kcmp": 272,
        "bpf": 280, "perf_event_open": 241, "userfaultfd": 282,
        "add_key": 217, "request_key": 218, "keyctl": 219,
        "mount": 40, "umount2": 39, "pivot_root": 41, "chroot": 51, "unshare": 97, "setns": 268,
        "init_module": 105, "finit_module": 273, "delete_module": 106, "kexec_load": 104, "kexec_file_load": 294,
        "open_by_handle_at": 265, "personality": 92, "setsid": 157, "setpgid": 154,
        "truncate": 45, "fchmodat": 53, "fchownat": 54,
        "fchmod": 52, "fchown": 55, "fsetxattr": 7, "fremovexattr": 16,
        "setxattr": 5, "lsetxattr": 6, "removexattr": 14, "lremovexattr": 15,
        "shmget": 194, "semget": 190, "msgget": 186, "mq_open": 180,
        "setpriority": 140, "sched_setparam": 118, "sched_setscheduler": 119, "sched_setaffinity": 122,
        "sched_setattr": 274, "ioprio_set": 30, "migrate_pages": 238, "move_pages": 239,
        "rt_sigqueueinfo": 138, "rt_tgsigqueueinfo": 240, "tkill": 130, "tgkill": 131, "kill": 129,
        "prlimit64": 261, "clone": 220, "execve": 221, "execveat": 281,
    }),
}

# Landlock no cubre los cambios de permisos, duenos ni atributos, ni truncate() antes de su ABI
# 3: sin prohibirlos aqui se podria vaciar un fichero de la aplicacion o cambiarle los permisos.
# setsid y setpgid: el lanzador mata el grupo de procesos entero y nadie debe poder salirse
LLAMADAS_PROHIBIDAS = (
    "socket", "io_uring_setup", "io_uring_enter", "io_uring_register",
    "ptrace", "process_vm_readv", "process_vm_writev", "process_madvise", "process_mrelease", "kcmp",
    "pidfd_open", "pidfd_getfd", "pidfd_send_signal", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "tkill",
    "bpf", "perf_event_open", "userfaultfd", "add_key", "request_key", "keyctl",
    "mount", "umount2", "pivot_root", "chroot", "unshare", "setns", "open_tree", "move_mount", "fsopen",
    "fsmount", "mount_setattr", "init_module", "finit_module", "delete_module", "kexec_load",
    "kexec_file_load", "open_by_handle_at", "personality", "setsid", "setpgid",
    "truncate", "chmod", "fchmodat", "fchmodat2", "chown", "lchown", "fchownat", "fchmod", "fchown",
    "setxattr", "lsetxattr", "setxattrat", "removexattr", "lremovexattr", "removexattrat",
    "fsetxattr", "fremovexattr",
    "shmget", "semget", "msgget", "mq_open",
    "setpriority", "sched_setparam", "sched_setscheduler", "sched_setaffinity", "sched_setattr",
    "ioprio_set", "migrate_pages", "move_pages",
)
LLAMADAS_CREAR_PROCESO = ("fork", "vfork", "execve", "execveat")


class AislamientoError(RuntimeError):
    """El kernel no puede aislar el proceso; el mensaje dice que falta."""


class _ProgramaBpf(ctypes.Structure):
    _fields_ = [("longitud", ctypes.c_ushort), ("instrucciones", ctypes.c_void_p)]


_libc = ctypes.CDLL(None, use_errno=True) if sys.platform.startswith("linux") else None


def _comprobar(resultado: int, operacion: str) -> int:
    if resultado < 0:
        codigo = ctypes.get_errno()
        raise AislamientoError(f"{operacion}: {os.strerror(codigo)} ({errno.errorcode.get(codigo, codigo)})")
    return resultado


def _llamar(operacion: str, numero: int, *argumentos: int | bytes | None) -> int:
    # syscall() es variadica: sin c_long, ctypes pasaria los enteros como int de 32 bits
    convertidos = [ctypes.c_long(argumento) if isinstance(argumento, int) else argumento for argumento in argumentos]
    _libc.syscall.restype = ctypes.c_long
    return _comprobar(_libc.syscall(ctypes.c_long(numero), *convertidos), operacion)


def _arquitecturaActual() -> Arquitectura:
    nombre = platform.machine()
    # un Python de 32 bits en un kernel de 64 usa otra tabla de llamadas
    if nombre not in ARQUITECTURAS or ctypes.sizeof(ctypes.c_void_p) != 8:
        raise AislamientoError(f"arquitectura no soportada ({nombre}); solo x86_64 y aarch64 de 64 bits")
    return ARQUITECTURAS[nombre]


def _permitirRuta(reglas: int, ruta: str, derechos: int, derechosConocidos: int) -> None:
    try:
        descriptor = os.open(ruta, os.O_PATH | os.O_CLOEXEC)
    except FileNotFoundError:
        # la lista cubre varias distribuciones: lo que no existe no necesita permiso
        return
    try:
        if not os.path.isdir(ruta):
            derechos &= DERECHOS_DE_FICHERO
        # struct landlock_path_beneath_attr es packed: u64 + s32 sin relleno
        _llamar(f"landlock_add_rule {ruta}", SYS_LANDLOCK_ADD_RULE, reglas, LANDLOCK_RULE_PATH_BENEATH,
                struct.pack("=Qi", derechos & derechosConocidos, descriptor), 0)
    finally:
        os.close(descriptor)


def _rutasDePython() -> set[str]:
    return {os.path.realpath(prefijo) for prefijo in (sys.prefix, sys.exec_prefix, sys.base_prefix, sys.base_exec_prefix)}


def restringirDisco(directorioTemporal: str, permitirProcesos: bool) -> None:
    """Limita con Landlock lo que el proceso ve del disco.

    Args:
        directorioTemporal: Unico directorio donde se podra escribir.
        permitirProcesos: Si se podran ejecutar los programas del sistema.

    Raises:
        AislamientoError: Si el kernel no tiene Landlock o rechaza las reglas.
    """
    abi = _llamar("Landlock no disponible (hace falta Linux 5.13 o superior con Landlock activo)",
                  SYS_LANDLOCK_CREATE_RULESET, None, 0, LANDLOCK_CREATE_RULESET_VERSION)
    derechosConocidos = sum(derechos for version, derechos in DERECHOS_FS_POR_ABI if abi >= version)
    atributos = struct.pack("=Q", derechosConocidos)
    if abi >= ABI_CON_RED:
        atributos += struct.pack("=Q", RED_TCP)
    if abi >= ABI_CON_AMBITO:
        atributos += struct.pack("=Q", AMBITO_SOCKETS_ABSTRACTOS_Y_SENIALES)
    reglas = _llamar("landlock_create_ruleset", SYS_LANDLOCK_CREATE_RULESET, atributos, len(atributos), 0)
    try:
        derechosSistema = DERECHOS_LECTURA | (FS_EJECUTAR if permitirProcesos else 0)
        for ruta in (*RUTAS_SISTEMA, *_rutasDePython()):
            _permitirRuta(reglas, ruta, derechosSistema, derechosConocidos)
        for ruta in RUTAS_LECTURA:
            _permitirRuta(reglas, ruta, DERECHOS_LECTURA, derechosConocidos)
        _permitirRuta(reglas, RUTA_NULA, FS_LEER_FICHERO | FS_ESCRIBIR, derechosConocidos)
        _permitirRuta(reglas, directorioTemporal, DERECHOS_TEMPORAL, derechosConocidos)
        _llamar("landlock_restrict_self", SYS_LANDLOCK_RESTRICT_SELF, reglas, 0)
    finally:
        os.close(reglas)


def _instruccion(codigo: int, valor: int, siCierto: int = 0, siFalso: int = 0) -> bytes:
    return struct.pack("=HBBI", codigo, siCierto, siFalso, valor)


def _devolverError(codigo: int) -> bytes:
    return _instruccion(BPF_DEVOLVER, SECCOMP_RET_ERRNO | codigo)


def _prohibir(numeros: Iterable[int], codigo: int) -> list[bytes]:
    # cada prohibicion lleva su propio retorno: los saltos de BPF son de 8 bits y una salida
    # comun al final quedaria fuera de alcance
    return [parte for numero in numeros for parte in (_instruccion(BPF_SALTAR_SI_IGUAL, numero, 0, 1), _devolverError(codigo))]


def _permitirSiArgumento(numero: int, codigoSalto: int, valor: int) -> list[bytes]:
    """Para esa llamada, permite solo si el primer argumento cumple la comparacion."""
    return [
        _instruccion(BPF_SALTAR_SI_IGUAL, numero, 0, 4),
        _instruccion(BPF_CARGAR, DESPLAZAMIENTO_ARGUMENTO_0),
        _instruccion(codigoSalto, valor, 0, 1),
        _instruccion(BPF_DEVOLVER, SECCOMP_RET_ALLOW),
        _devolverError(errno.EPERM),
    ]


def construirFiltro(arquitectura: Arquitectura, permitirProcesos: bool, pid: int) -> bytes:
    """Construye el programa BPF que filtra las llamadas al sistema.

    Args:
        arquitectura: Tabla de llamadas del procesador.
        permitirProcesos: Si la herramienta necesita lanzar programas (exiftool).
        pid: PID del proceso, el unico al que podra enviar seniales si no crea otros.

    Returns:
        Las instrucciones ``struct sock_filter`` seguidas.
    """
    llamadas = arquitectura.llamadas
    filtro = [
        _instruccion(BPF_CARGAR, DESPLAZAMIENTO_ARQUITECTURA),
        _instruccion(BPF_SALTAR_SI_IGUAL, arquitectura.identificador, 1, 0),
        _instruccion(BPF_DEVOLVER, SECCOMP_RET_KILL_PROCESS),
        _instruccion(BPF_CARGAR, DESPLAZAMIENTO_LLAMADA),
        _instruccion(BPF_SALTAR_SI_MAYOR_O_IGUAL, BIT_X32, 0, 1),
        _instruccion(BPF_DEVOLVER, SECCOMP_RET_KILL_PROCESS),
    ]
    filtro += _prohibir((llamadas[nombre] for nombre in LLAMADAS_PROHIBIDAS if nombre in llamadas), errno.EPERM)
    # clone3 recibe las banderas en memoria y BPF no puede mirarlas. Con ENOSYS, glibc recurre a
    # clone, que si se filtra
    filtro += _prohibir([llamadas["clone3"]], errno.ENOSYS)
    # prlimit64 con 0 es el propio proceso (lo usa setrlimit); con otro PID recortaria a la app
    filtro += _permitirSiArgumento(llamadas["prlimit64"], BPF_SALTAR_SI_IGUAL, 0)
    if permitirProcesos:
        # aqui kill hace falta para cortar exiftool si se cuelga; desde la ABI 6 Landlock impide
        # ademas alcanzar procesos de fuera
        filtro += [
            _instruccion(BPF_SALTAR_SI_IGUAL, llamadas["clone"], 0, 4),
            _instruccion(BPF_CARGAR, DESPLAZAMIENTO_ARGUMENTO_0),
            _instruccion(BPF_SALTAR_SI_BITS, CLONE_NAMESPACES, 0, 1),
            _devolverError(errno.EPERM),
            _instruccion(BPF_DEVOLVER, SECCOMP_RET_ALLOW),
        ]
    else:
        filtro += _prohibir((llamadas[nombre] for nombre in LLAMADAS_CREAR_PROCESO if nombre in llamadas), errno.EPERM)
        filtro += _permitirSiArgumento(llamadas["clone"], BPF_SALTAR_SI_BITS, CLONE_THREAD)
        filtro += _permitirSiArgumento(llamadas["kill"], BPF_SALTAR_SI_IGUAL, pid)
        filtro += _permitirSiArgumento(llamadas["tgkill"], BPF_SALTAR_SI_IGUAL, pid)
    filtro.append(_instruccion(BPF_DEVOLVER, SECCOMP_RET_ALLOW))
    return b"".join(filtro)


def restringirLlamadas(permitirProcesos: bool) -> None:
    """Instala el filtro de seccomp.

    Args:
        permitirProcesos: Si la herramienta necesita lanzar programas.

    Raises:
        AislamientoError: Si la arquitectura no esta soportada o el kernel rechaza el filtro.
    """
    arquitectura = _arquitecturaActual()
    instrucciones = construirFiltro(arquitectura, permitirProcesos, os.getpid())
    memoria = ctypes.create_string_buffer(instrucciones, len(instrucciones))
    programa = _ProgramaBpf(len(instrucciones) // 8, ctypes.addressof(memoria))
    _llamar("seccomp", arquitectura.llamadas["seccomp"], SECCOMP_SET_MODE_FILTER, 0, ctypes.addressof(programa))


def aislar(directorioTemporal: str, permitirProcesos: bool) -> None:
    """Encierra el proceso actual y todos los que cree. No se puede deshacer.

    Args:
        directorioTemporal: Unico directorio donde se podra escribir.
        permitirProcesos: Si la herramienta necesita lanzar programas del sistema.

    Raises:
        AislamientoError: Si no se puede aplicar alguna de las dos barreras.
    """
    # Landlock y seccomp solo atan al hilo que los pide: otro hilo ya abierto quedaria libre
    if len(os.listdir("/proc/self/task")) != 1:
        raise AislamientoError("el proceso ya tiene mas de un hilo")
    # sin esto el kernel exige CAP_SYS_ADMIN, y un binario setuid podria salirse del encierro
    _comprobar(_libc.prctl(PR_SET_NO_NEW_PRIVS, *(ctypes.c_ulong(valor) for valor in (1, 0, 0, 0))), "no_new_privs")
    restringirDisco(directorioTemporal, permitirProcesos)
    restringirLlamadas(permitirProcesos)
