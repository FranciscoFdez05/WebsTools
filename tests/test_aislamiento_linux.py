"""Tests de las barreras del kernel: el filtro simulado (en cualquier sistema) y ataques reales (Linux).

Los ataques se lanzan desde un proceso ya encerrado, como haria un archivo que explotase un
fallo de un parser.
"""

import errno
import json
import os
import struct
import subprocess
import sys

import pytest

from categories.archivos import aislamiento_linux as aislamiento

soloLinux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Landlock y seccomp solo existen en Linux")
RAIZ_PROYECTO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PID = 4321
PERMITIDA = aislamiento.SECCOMP_RET_ALLOW
MUERTE = aislamiento.SECCOMP_RET_KILL_PROCESS
EPERM = aislamiento.SECCOMP_RET_ERRNO | errno.EPERM
ENOSYS = aislamiento.SECCOMP_RET_ERRNO | errno.ENOSYS


def _simular(filtro, arquitectura, numero, argumento=0):
    """Interprete minimo de BPF: devuelve la decision del filtro para una llamada."""
    datos = struct.pack("<iIQ6Q", numero, arquitectura, 0, argumento, 0, 0, 0, 0, 0)
    instrucciones = list(struct.iter_unpack("=HBBI", filtro))
    acumulador, posicion = 0, 0
    while True:
        codigo, siCierto, siFalso, valor = instrucciones[posicion]
        posicion += 1
        if codigo == aislamiento.BPF_CARGAR:
            acumulador = struct.unpack_from("<I", datos, valor)[0]
        elif codigo == aislamiento.BPF_DEVOLVER:
            return valor
        else:
            cierto = {
                aislamiento.BPF_SALTAR_SI_IGUAL: acumulador == valor,
                aislamiento.BPF_SALTAR_SI_MAYOR_O_IGUAL: acumulador >= valor,
                aislamiento.BPF_SALTAR_SI_BITS: bool(acumulador & valor),
            }[codigo]
            posicion += siCierto if cierto else siFalso


@pytest.fixture(params=sorted(aislamiento.ARQUITECTURAS))
def arquitectura(request):
    return aislamiento.ARQUITECTURAS[request.param]


@pytest.mark.parametrize("permitirProcesos", [False, True])
def test_filtro_decideBienTodasLasLlamadas(arquitectura, permitirProcesos):
    filtro = aislamiento.construirFiltro(arquitectura, permitirProcesos, PID)
    nombres = {numero: nombre for nombre, numero in arquitectura.llamadas.items()}
    assert len(nombres) == len(arquitectura.llamadas), "numeros repetidos"
    conArgumento = {"clone", "kill", "tgkill", "prlimit64", "clone3"}
    for numero in range(600):
        nombre = nombres.get(numero)
        if nombre in conArgumento:
            continue
        prohibida = nombre in aislamiento.LLAMADAS_PROHIBIDAS or (nombre in aislamiento.LLAMADAS_CREAR_PROCESO and not permitirProcesos)
        assert _simular(filtro, arquitectura.identificador, numero) == (EPERM if prohibida else PERMITIDA), (numero, nombre)


def test_filtro_otraArquitecturaOX32MatanElProceso(arquitectura):
    filtro = aislamiento.construirFiltro(arquitectura, False, PID)
    assert _simular(filtro, 0x40000003, 1) == MUERTE  # i386
    assert _simular(filtro, arquitectura.identificador, aislamiento.BIT_X32 | 41) == MUERTE
    assert _simular(filtro, arquitectura.identificador, -1) == MUERTE


@pytest.mark.parametrize("permitirProcesos, nombre, argumento, esperado", [
    (False, "clone", aislamiento.CLONE_THREAD, PERMITIDA),
    (False, "clone", 17, EPERM),
    (True, "clone", 17, PERMITIDA),
    (True, "clone", 17 | 0x10000000, EPERM),  # CLONE_NEWUSER
    (False, "clone3", 0, ENOSYS),
    (True, "clone3", 0, ENOSYS),
    (False, "kill", PID, PERMITIDA),
    (False, "kill", 1, EPERM),
    (False, "kill", 2**32 - 1, EPERM),  # -1: todos los procesos del usuario
    (False, "tgkill", 1, EPERM),
    (False, "prlimit64", 0, PERMITIDA),
    (True, "prlimit64", 1, EPERM),
])
def test_filtro_llamadasQueDependenDelArgumento(arquitectura, permitirProcesos, nombre, argumento, esperado):
    filtro = aislamiento.construirFiltro(arquitectura, permitirProcesos, PID)
    assert _simular(filtro, arquitectura.identificador, arquitectura.llamadas[nombre], argumento) == esperado


def test_llamadasProhibidas_tienenNumeroEnX86():
    assert set(aislamiento.LLAMADAS_PROHIBIDAS) <= aislamiento.ARQUITECTURAS["x86_64"].llamadas.keys()


# --- ataques reales ----------------------------------------------------------------------

def _atacar(tmp_path, ataque, permitirProcesos=False):
    """Ejecuta el ataque encerrado y devuelve "hecho" o el nombre de la excepcion."""
    dentro = tmp_path / "dentro"
    dentro.mkdir(exist_ok=True)
    guion = tmp_path / "ataque.py"
    guion.write_text(
        "import ctypes, json, os, resource, signal, socket, subprocess, sys, threading\n"
        f"sys.path.append({RAIZ_PROYECTO!r})\n"
        "from categories.archivos import aislamiento_linux\n"
        f"fuera, proyecto, padre = {str(tmp_path)!r}, {RAIZ_PROYECTO!r}, os.getppid()\n"
        "libc = ctypes.CDLL(None, use_errno=True)\n"
        "def exigir(resultado):\n"
        "    if resultado < 0: raise OSError(ctypes.get_errno(), 'bloqueado')\n"
        f"aislamiento_linux.aislar(os.getcwd(), {permitirProcesos})\n"
        "try:\n"
        f"    {ataque}\n"
        "    print(json.dumps('hecho'))\n"
        "except Exception as error:\n"
        "    print(json.dumps(type(error).__name__))\n",
        encoding="utf-8",
    )
    proceso = subprocess.run([sys.executable, "-I", str(guion)], capture_output=True, timeout=30, cwd=dentro, check=False)
    assert proceso.returncode == 0, proceso.stderr.decode()
    return json.loads(proceso.stdout)


@soloLinux
@pytest.mark.parametrize("permitirProcesos", [False, True])
@pytest.mark.parametrize("ataque", [
    "open(f'{proyecto}/config.ini').read()",
    "open(f'{fuera}/secreto.txt').read()",
    "open(f'{fuera}/secreto.txt', 'w')",
    "open(f'{fuera}/nuevo.txt', 'w')",
    "os.unlink(f'{fuera}/secreto.txt')",
    "os.rename(f'{fuera}/secreto.txt', 'robado.txt')",
    "os.truncate(f'{fuera}/secreto.txt', 0)",
    "os.chmod(f'{fuera}/secreto.txt', 0o777)",
    "os.fchmod(os.open('/usr/bin/env', os.O_RDONLY), 0o777)",
    "os.listdir(proyecto)",
    "os.symlink(f'{fuera}/secreto.txt', 'enlace')",
    "open(f'/proc/{padre}/environ').read()",
    "open('/proc/self/environ').read()",
    "open('/etc/passwd').read()",
    "socket.socket(socket.AF_INET, socket.SOCK_STREAM)",
    "socket.socket(socket.AF_INET, socket.SOCK_DGRAM)",
    "socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)",
    "resource.prlimit(padre, resource.RLIMIT_CPU, (1, 1))",
    "os.setsid()",
    "exigir(libc.unshare(0x10000000))",
    "exigir(libc.ptrace(16, padre, 0, 0))",
])
def test_linux_ataqueBloqueado(tmp_path, ataque, permitirProcesos):
    secreto = tmp_path / "secreto.txt"
    secreto.write_text("secreto", encoding="utf-8")
    assert _atacar(tmp_path, ataque, permitirProcesos) in ("PermissionError", "OSError")
    assert secreto.read_text(encoding="utf-8") == "secreto"
    assert secreto.stat().st_mode & 0o777 != 0o777


@soloLinux
@pytest.mark.parametrize("ataque", ["os.fork()", "subprocess.run(['/bin/true'])", "os.execv('/bin/true', ['true'])", "os.kill(padre, 0)"])
def test_linux_sinPermisoNoHayProcesosNiSeniales(tmp_path, ataque):
    assert _atacar(tmp_path, ataque) == "PermissionError"


@soloLinux
@pytest.mark.parametrize("permitirProcesos, uso", [
    (False, "open('propio.txt', 'w').write('x'); os.rename('propio.txt', 'otro.txt'); os.unlink('otro.txt')"),
    (False, "hilo = threading.Thread(target=int); hilo.start(); hilo.join()"),
    (False, "open('/dev/null', 'w').write('x'); os.urandom(8)"),
    (True, "subprocess.run(['/bin/true'], check=True)"),
])
def test_linux_loNecesarioSigueFuncionando(tmp_path, permitirProcesos, uso):
    assert _atacar(tmp_path, uso, permitirProcesos) == "hecho"


@soloLinux
def test_linux_noEjecutaLoQueElMismoEscribe(tmp_path):
    ataque = (
        "fd = os.open('malo', os.O_CREAT | os.O_WRONLY, 0o755); os.write(fd, open('/bin/true', 'rb').read()); os.close(fd); "
        "subprocess.run(['./malo'], check=True)"
    )
    assert _atacar(tmp_path, ataque, permitirProcesos=True) == "PermissionError"


@soloLinux
def test_linux_elEncierroLoHeredanLosHijos(tmp_path):
    secreto = tmp_path / "secreto.txt"
    secreto.write_text("secreto", encoding="utf-8")
    assert _atacar(tmp_path, "subprocess.run(['/bin/cat', f'{fuera}/secreto.txt'], check=True, capture_output=True)", True) == "CalledProcessError"
