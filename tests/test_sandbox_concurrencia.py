"""Tests del reparto de turnos, del servidor de fork y de las herramientas de otras categorias en el sandbox."""

import io
import json
import os
import subprocess
import threading
import time

import pytest

import catalogo
from categories.archivos import logic, sandbox, sandbox_fork, sandbox_servidor
from categories.texto import logic as logicTexto
from categories.utilidades import logic as logicUtilidades
from config import Config

soloLinux = pytest.mark.skipif(not sandbox_fork.disponible(), reason="el servidor de fork solo existe en Linux")


@pytest.fixture
def cliente():
    from app import app, limiter

    with app.app_context():
        limiter.reset()
    return app.test_client()


# --- turnos ------------------------------------------------------------------------------

def test_turnos_sinHuecoEsperaYDespuesRechaza():
    limite = sandbox.LimiteSimultaneos(lambda: 1)
    with limite.turno(1):
        inicio = time.monotonic()
        with pytest.raises(sandbox.SandboxOcupado):
            with limite.turno(0.2):
                pass
        assert time.monotonic() - inicio >= 0.2
    with limite.turno(0.2):
        assert limite.enUso == 1
    assert limite.enUso == 0


def test_turnos_seLiberanAunqueFalleLaHerramienta():
    limite = sandbox.LimiteSimultaneos(lambda: 1)
    with pytest.raises(RuntimeError):
        with limite.turno(1):
            raise RuntimeError("fallo")
    assert limite.enUso == 0


def test_turnos_elMaximoSeLeeEnCadaTurno():
    maximo = [1]
    limite = sandbox.LimiteSimultaneos(lambda: maximo[0])
    with limite.turno(1):
        maximo[0] = 2
        with limite.turno(0.2):
            assert limite.enUso == 2


def test_turnos_quienEsperaEntraAlQuedarHueco():
    limite = sandbox.LimiteSimultaneos(lambda: 1)
    entro = threading.Event()

    def esperar():
        with limite.turno(5):
            entro.set()

    with limite.turno(1):
        hilo = threading.Thread(target=esperar)
        hilo.start()
        time.sleep(0.1)
        assert not entro.is_set()
    hilo.join(5)
    assert entro.is_set()


def test_turnos_porOrdenDeLlegada():
    limite = sandbox.LimiteSimultaneos(lambda: 1)
    orden = []

    def esperar(nombre):
        with limite.turno(5):
            orden.append(nombre)

    with limite.turno(1):
        hilos = []
        for nombre in ("primero", "segundo", "tercero"):
            hilo = threading.Thread(target=esperar, args=(nombre,))
            hilo.start()
            hilos.append(hilo)
            # que cada uno llegue a la cola antes que el siguiente
            while limite.enEspera < len(hilos):
                time.sleep(0.01)
    for hilo in hilos:
        hilo.join(5)
    assert orden == ["primero", "segundo", "tercero"]


def test_turnos_demasiadosEsperandoEs503AlMomento():
    limite = sandbox.LimiteSimultaneos(lambda: 1, lambda: 1)

    def esperarSinTurno():
        with pytest.raises(sandbox.SandboxOcupado):
            with limite.turno(0.5):
                pass

    with limite.turno(1):
        hilo = threading.Thread(target=esperarSinTurno)
        hilo.start()
        while limite.enEspera < 1:
            time.sleep(0.01)
        inicio = time.monotonic()
        with pytest.raises(sandbox.SandboxOcupado):
            with limite.turno(5):
                pass
        assert time.monotonic() - inicio < 0.5
        hilo.join(5)


def test_turnos_quienEsperaVeSubirElMaximoSinQueNadieSalga():
    maximo = [1]
    limite = sandbox.LimiteSimultaneos(lambda: maximo[0])
    entro = threading.Event()

    def esperar():
        with limite.turno(5):
            entro.set()

    with limite.turno(1):
        hilo = threading.Thread(target=esperar)
        hilo.start()
        while limite.enEspera < 1:
            time.sleep(0.01)
        maximo[0] = 2
        assert entro.wait(limite.INTERVALO_REVISION_SEGUNDOS + 1)
    hilo.join(5)


def test_memoria_regexConTopePropio(monkeypatch):
    monkeypatch.setattr(Config, "sandboxMemoriaMb", 1536)
    assert sandbox._memoriaPara("probarRegex") == 512
    assert sandbox._memoriaPara("generarHashes") == 1536
    monkeypatch.setattr(Config, "sandboxMemoriaMb", 300)
    assert sandbox._memoriaPara("probarRegex") == 300


def test_solicitar_nuncaPasaDelMaximoDeProcesos(monkeypatch):
    monkeypatch.setattr(Config, "sandboxMaxSimultaneos", 2)
    monkeypatch.setattr(Config, "sandboxMaxEnEspera", 10)
    enCurso, maximoVisto, cerrojo = [0], [0], threading.Lock()

    def lanzarLento(nombreHerramienta, peticion, plazoSegundos):
        with cerrojo:
            enCurso[0] += 1
            maximoVisto[0] = max(maximoVisto[0], enCurso[0])
        time.sleep(0.1)
        with cerrojo:
            enCurso[0] -= 1
        return sandbox.codificarMensaje([{}], esTupla=False), 0, ""

    monkeypatch.setattr(sandbox, "_lanzar", lanzarLento)
    hilos = [threading.Thread(target=sandbox.ejecutar, args=("generarHashes", b"x")) for _ in range(6)]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join(10)
    assert maximoVisto[0] == 2


def test_rutas_servidorOcupadoEsUn503EnJson(cliente, monkeypatch):
    monkeypatch.setattr(Config, "sandboxMaxSimultaneos", 1)
    monkeypatch.setattr(Config, "sandboxEsperaSegundos", 0.1)
    with sandbox._turnos.turno(1):
        respuesta = cliente.post("/archivos/api/generar-hashes", data={"archivo": (io.BytesIO(b"x"), "a")}, content_type="multipart/form-data")
    assert respuesta.status_code == 503
    assert "procesos libres" in respuesta.get_json()["error"]


# --- herramientas de otras categorias ------------------------------------------------------

@pytest.fixture
def lanzamientos(monkeypatch):
    registro = []

    def lanzarFalso(nombreHerramienta, peticion, plazoSegundos):
        registro.append(nombreHerramienta)
        raise subprocess.TimeoutExpired("sandbox", plazoSegundos)

    monkeypatch.setattr(sandbox, "_lanzar", lanzarFalso)
    return registro


def test_leerQr_pasaPorElProcesoAislado(lanzamientos):
    with pytest.raises(ValueError, match="plazo"):
        logicUtilidades.leerQr(b"\x89PNG imagen")
    assert lanzamientos == ["leerQr"]


def test_leerQr_vacioNoLanzaNingunProceso(lanzamientos):
    with pytest.raises(ValueError, match="vacio"):
        logicUtilidades.leerQr(b"")
    assert lanzamientos == []


def test_probarRegex_pasaPorElProcesoAislado(lanzamientos):
    with pytest.raises(ValueError, match="retroceso catastrofico"):
        logicTexto.probarRegex("a+", "aaa")
    assert lanzamientos == ["probarRegex"]


# --- ordenes del servidor de fork ------------------------------------------------------------

ORDEN_VALIDA = {"herramienta": "generarHashes", "memoriaMb": 512, "segundosCpu": 10, "exigirAislamiento": True, "directorio": os.path.abspath(os.sep)}


def test_orden_idaYVuelta():
    orden = sandbox_servidor.Orden(**ORDEN_VALIDA)
    assert sandbox_servidor.interpretarOrden(sandbox_servidor.codificarOrden(orden), {"generarHashes"}) == orden


@pytest.mark.parametrize("cambio", [
    {"herramienta": "_ejecutarExiftool"},
    {"memoriaMb": "512"},
    {"memoriaMb": True},
    {"memoriaMb": 0},
    {"segundosCpu": -1},
    {"exigirAislamiento": 1},
    {"directorio": "relativo"},
    {"extra": 1},
])
def test_orden_manipuladaSeRechaza(cambio):
    with pytest.raises(ValueError):
        sandbox_servidor.interpretarOrden(json.dumps({**ORDEN_VALIDA, **cambio}).encode(), {"generarHashes"})


@pytest.mark.parametrize("datos", [b"", b"no es json", b"[]", b"\xff\xfe"])
def test_orden_ilegibleSeRechaza(datos):
    with pytest.raises(ValueError):
        sandbox_servidor.interpretarOrden(datos, {"generarHashes"})


def test_listo_idaYVuelta():
    datos = sandbox_servidor.codificarListo(["b", "a"], 120)
    assert sandbox_servidor.interpretarListo(datos) == (frozenset({"a", "b"}), 120)


@pytest.mark.parametrize("datos", [b"", b"listo", b"{}", b'{"listo": "a", "memoriaBaseMb": 1}', b'{"listo": [1], "memoriaBaseMb": 1}', b'{"listo": [], "memoriaBaseMb": -1}', b'{"listo": [], "memoriaBaseMb": true}'])
def test_listo_manipuladoSeRechaza(datos):
    with pytest.raises(ValueError):
        sandbox_servidor.interpretarListo(datos)


# --- eleccion entre fork y proceso nuevo ------------------------------------------------------

def test_lanzar_sinServidorForkUsaProcesoNuevo(monkeypatch):
    monkeypatch.setattr(sandbox_fork, "disponible", lambda: True)
    monkeypatch.setattr(sandbox, "_lanzarConFork", lambda *_: pytest.fail("con servidorFork=false no se usa"))
    assert sandbox.ejecutar("generarHashes", b"hola") == logic.generarHashes(b"hola")


def test_lanzar_servidorForkCaidoVuelveAlProcesoNuevo(monkeypatch):
    monkeypatch.setattr(Config, "sandboxServidorFork", True)
    monkeypatch.setattr(sandbox_fork, "disponible", lambda: True)
    intentos = []

    def forkCaido(*argumentos):
        intentos.append(argumentos[0])
        raise sandbox_fork.ServidorForkNoDisponible("prueba")

    monkeypatch.setattr(sandbox, "_lanzarConFork", forkCaido)
    assert sandbox.ejecutar("generarHashes", b"hola") == logic.generarHashes(b"hola")
    assert intentos == ["generarHashes"]


def test_recargarHerramientas_paraElServidorFork(monkeypatch):
    # la recarga redefine las funciones del modulo, pero conserva el objeto del servidor
    servidor = sandbox._servidorFork
    paradas = []
    monkeypatch.setattr(servidor, "detener", lambda: paradas.append(True))
    catalogo.recargarHerramientas()
    assert sandbox._servidorFork is servidor
    assert paradas == [True]


def test_servidorFork_arranqueFallidoEsperaAntesDeReintentar(monkeypatch):
    lanzamientosServidor = []

    def lanzarRoto(*argumentos, **opciones):
        lanzamientosServidor.append(argumentos)
        raise OSError("sin python")

    # SOCK_SEQPACKET no existe en Windows; aqui solo importa que el arranque falle
    monkeypatch.setattr(sandbox_fork.socket, "SOCK_SEQPACKET", 5, raising=False)
    monkeypatch.setattr(sandbox_fork.socket, "AF_UNIX", 1, raising=False)
    monkeypatch.setattr(sandbox_fork.socket, "socketpair", lambda *_: _ParFalso())
    servidor = sandbox_fork.ServidorFork(dict, lanzar=lanzarRoto)
    for _ in range(3):
        with pytest.raises(sandbox_fork.ServidorForkNoDisponible):
            servidor._canalPara("generarHashes")
    assert len(lanzamientosServidor) == 1


class _SocketFalso:
    def fileno(self):
        return -1

    def close(self):
        pass


class _ParFalso(tuple):
    def __new__(cls):
        return super().__new__(cls, (_SocketFalso(), _SocketFalso()))


# --- Linux: servidor de fork real ---------------------------------------------------------------

@pytest.fixture
def conServidorFork(monkeypatch):
    monkeypatch.setattr(Config, "sandboxServidorFork", True)
    yield sandbox._servidorFork
    sandbox.detenerServidorFork()


@soloLinux
def test_linux_fork_devuelveLoMismoQueLaLogica(conServidorFork):
    assert sandbox.ejecutar("generarHashes", b"hola") == logic.generarHashes(b"hola")
    assert conServidorFork._proceso is not None


@soloLinux
def test_linux_fork_esMasRapidoQueUnProcesoNuevo(conServidorFork, monkeypatch):
    sandbox.ejecutar("generarHashes", b"calentar")
    inicio = time.perf_counter()
    for _ in range(5):
        sandbox.ejecutar("generarHashes", b"x")
    conFork = time.perf_counter() - inicio
    monkeypatch.setattr(Config, "sandboxServidorFork", False)
    inicio = time.perf_counter()
    for _ in range(5):
        sandbox.ejecutar("generarHashes", b"x")
    assert conFork < time.perf_counter() - inicio


@soloLinux
def test_linux_fork_conservaElMensajeDeError(conServidorFork):
    with pytest.raises(ValueError, match="no es una base de datos SQLite"):
        sandbox.ejecutar("explorarBaseDatos", b"otra cosa")


@soloLinux
def test_linux_fork_regexColgadaSeCorta(conServidorFork):
    with pytest.raises(ValueError, match="retroceso catastrofico"):
        logicTexto.probarRegex(r"(a+)+$", "a" * 60 + "b")
    # el servidor sigue sirviendo despues de matar al hijo
    assert logicTexto.probarRegex("a", "aa")["total"] == 2


@soloLinux
def test_linux_fork_servidorMuertoSeRelanza(conServidorFork):
    sandbox.ejecutar("generarHashes", b"x")
    anterior = conServidorFork._proceso
    anterior.kill()
    anterior.wait(5)
    assert sandbox.ejecutar("generarHashes", b"hola") == logic.generarHashes(b"hola")
    assert conServidorFork._proceso is not anterior


@soloLinux
def test_linux_fork_servidorSinSecretosEnElEntorno(conServidorFork, monkeypatch):
    sandbox.detenerServidorFork()
    monkeypatch.setenv("SECRET_KEY", "secreto-de-prueba")
    sandbox.ejecutar("generarHashes", b"x")
    with open(f"/proc/{conServidorFork._proceso.pid}/environ", "rb") as entorno:
        assert b"secreto-de-prueba" not in entorno.read()


@soloLinux
def test_linux_fork_variasPeticionesALaVez(conServidorFork, monkeypatch):
    monkeypatch.setattr(Config, "sandboxMaxSimultaneos", 4)
    # las 8 caben: 4 en marcha y 4 en cola. Con el maximo por defecto alguna se rechaza (503)
    monkeypatch.setattr(Config, "sandboxMaxEnEspera", 8)
    resultados = []
    hilos = [threading.Thread(target=lambda i=i: resultados.append(sandbox.ejecutar("generarHashes", bytes([i])))) for i in range(8)]
    for hilo in hilos:
        hilo.start()
    for hilo in hilos:
        hilo.join(30)
    assert sorted(r["md5"] for r in resultados) == sorted(logic.generarHashes(bytes([i]))["md5"] for i in range(8))


@soloLinux
def test_linux_fork_ordenRechazadaNoTiraElServidor(conServidorFork, tmp_path):
    sandbox.ejecutar("generarHashes", b"x")
    proceso = conServidorFork._proceso
    orden = sandbox_servidor.Orden("generarHashes", 512, 5, False, "relativo")
    with pytest.raises(sandbox_fork.ServidorForkNoDisponible, match="directorio"):
        with open(tmp_path / "salida", "w+b") as salida, open(tmp_path / "diagnostico", "w+b") as diagnostico:
            conServidorFork.ejecutar(orden, b"", salida, diagnostico, 5)
    assert conServidorFork._proceso is proceso and proceso.poll() is None


@soloLinux
def test_linux_fork_hijoMuereConElServidor(conServidorFork):
    sandbox.ejecutar("generarHashes", b"x")
    resultado = {}

    def colgarse():
        inicio = time.monotonic()
        try:
            sandbox.solicitar("probarRegex", {"patron": "(a+)+$", "texto": "a" * 60 + "b"}, plazoSegundos=60)
        except Exception as error:
            resultado["error"] = error
        resultado["segundos"] = time.monotonic() - inicio

    hilo = threading.Thread(target=colgarse)
    hilo.start()
    time.sleep(1)
    conServidorFork._proceso.kill()
    hilo.join(30)
    assert resultado["segundos"] < 15
    assert isinstance(resultado["error"], ValueError)


@soloLinux
def test_linux_fork_detenerNoCortaLosAnalisisEnCurso(conServidorFork):
    sandbox.ejecutar("generarHashes", b"x")
    resultado = {}
    datos = os.urandom(32 * 1024 * 1024)
    hilo = threading.Thread(target=lambda: resultado.setdefault("hashes", sandbox.ejecutar("generarHashes", datos)))
    hilo.start()
    time.sleep(0.05)
    sandbox.detenerServidorFork()
    hilo.join(60)
    assert resultado["hashes"] == logic.generarHashes(datos)


def test_qr_noPisaElTopeDePixelesDeOtrasHerramientasAlImportarse(monkeypatch):
    """En el servidor de fork todos los modulos comparten el global de Pillow."""
    import importlib

    from PIL import Image

    from categories.utilidades import qr_proceso

    monkeypatch.setattr(Image, "MAX_IMAGE_PIXELS", 123)
    importlib.reload(qr_proceso)
    assert Image.MAX_IMAGE_PIXELS == 123
    with pytest.raises(ValueError):
        qr_proceso.leerQr(b"no es una imagen")
    assert Image.MAX_IMAGE_PIXELS == qr_proceso.MAX_PIXELES_QR
