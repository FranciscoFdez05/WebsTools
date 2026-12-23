"""Tests del proceso aislado donde se procesan los archivos subidos."""

import importlib
import io
import os
import subprocess
import sys
import time

import pytest

from categories.archivos import logic, routes, sandbox, sandbox_proceso
from config import Config

soloLinux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="los limites y barreras del kernel solo existen en Linux")


@pytest.fixture
def cliente():
    from app import app, limiter

    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def suplantarProceso(monkeypatch, tmp_path):
    """Cambia el script del proceso aislado por otro con el codigo indicado."""
    def suplantar(codigo):
        ruta = tmp_path / "suplente.py"
        ruta.write_text(codigo, encoding="utf-8")
        monkeypatch.setattr(sandbox, "RUTA_PROCESO_SANDBOX", str(ruta))

    return suplantar


def _responder(expresion, previo=""):
    """Codigo de un proceso suplente que responde con el valor de una expresion."""
    return (
        f"import sys; sys.path.append({sandbox_proceso.RAIZ_PROYECTO!r})\n"
        "from categories.archivos.sandbox_proceso import codificarMensaje\n"
        f"{previo}\n"
        f"sys.stdout.buffer.write(codificarMensaje([{expresion}], esTupla=False))\n"
    )


# --- mensajes ----------------------------------------------------------------------------

def test_mensaje_idaYVueltaSinConfundirDatosConLaMarca():
    valores = [b"\x00\xff\n{", "año", 3, None, {"longitud": 5}, b""]
    cabecera, recibidos = sandbox_proceso.decodificarMensaje(sandbox_proceso.codificarMensaje(valores, esTupla=True))
    assert recibidos == valores
    assert cabecera["esTupla"] is True


@pytest.mark.parametrize("mensaje", [
    b"", b"\n", b"no es json\n", b"[]\n", b"{}\n", b'{"valores": 3}\n', b'{"valores": []}', b'{"valores": [1]}\n',
    b'{"valores": [{"longitud": 9}]}\nabc', b'{"valores": [{"longitud": -1}]}\nabc', b'{"valores": [{"longitud": true}]}\nabc',
    b'{"valores": [{"longitud": 1, "json": 1}]}\nabc', b"\xff\xfe\n",
])
def test_mensaje_manipuladoSeRechaza(mensaje):
    with pytest.raises(ValueError):
        sandbox_proceso.decodificarMensaje(mensaje)


# --- lanzador ----------------------------------------------------------------------------

def test_ejecutar_devuelveLoMismoQueLaLogica():
    assert sandbox.ejecutar("generarHashes", b"hola") == logic.generarHashes(b"hola")


def test_listaBlanca_todasLasFuncionesExisten():
    for herramienta in sandbox_proceso.HERRAMIENTAS.values():
        assert callable(getattr(importlib.import_module(herramienta.rutaModulo), herramienta.funcion))


def test_ejecutar_rechazaFuncionesFueraDeLaLista():
    with pytest.raises(KeyError):
        sandbox.ejecutar("_ejecutarExiftool", ["-ver"])


def test_ejecutar_conservaElMensajeDeError():
    with pytest.raises(ValueError, match="no es una base de datos SQLite"):
        sandbox.ejecutar("explorarBaseDatos", b"otra cosa")


def test_ejecutar_plazoAgotadoMataElProceso(monkeypatch, suplantarProceso):
    suplantarProceso("import time; time.sleep(60)")
    monkeypatch.setattr(Config, "sandboxPlazoSegundos", 1)
    with pytest.raises(ValueError, match="plazo"):
        sandbox.ejecutar("generarHashes", b"x")


def test_ejecutar_procesoMuertoNoFiltraElDetalle(suplantarProceso):
    suplantarProceso("import os, sys; sys.stderr.write('detalle interno'); sys.stderr.flush(); os._exit(3)")
    with pytest.raises(ValueError, match="sin respuesta") as error:
        sandbox.ejecutar("generarHashes", b"x")
    assert "detalle interno" not in str(error.value)


@pytest.mark.parametrize("respuesta", ['{"valores": []}', '{"valores": [], "esTupla": false}', '{"valores": [], "esTupla": 1}'])
def test_ejecutar_respuestaIncompletaNoRevienta(suplantarProceso, respuesta):
    suplantarProceso(f"print({respuesta!r})")
    with pytest.raises(ValueError, match="sin respuesta"):
        sandbox.ejecutar("generarHashes", b"x")


def test_ejecutar_respuestaGiganteNoSeCargaEnMemoria(monkeypatch, suplantarProceso):
    monkeypatch.setattr(sandbox, "MAX_BYTES_FICHERO", 1000)
    suplantarProceso(_responder("b'x' * 2000"))
    with pytest.raises(ValueError, match="demasiado grande"):
        sandbox.ejecutar("generarHashes", b"x")


def test_errorDeProgramacion_esUn500YNoCulpaAlArchivo(cliente):
    # un entero donde la funcion espera bytes provoca un TypeError real dentro del proceso
    with pytest.raises(sandbox.FalloHerramientaError, match="TypeError"):
        sandbox.ejecutar("generarHashes", 5)


def test_rutas_distinguenFalloPropioYFaltaDeAislamiento(cliente, monkeypatch):
    for campo, codigo in (("fallo", 500), ("aislamiento", 503)):
        respuesta = sandbox_proceso.codificarMensaje([], **{campo: "detalle interno"})
        monkeypatch.setattr(sandbox, "_lanzar", lambda *_, contenido=respuesta: (contenido, 0, ""))
        recibida = cliente.post("/archivos/api/generar-hashes", data={"archivo": (io.BytesIO(b"x"), "a")}, content_type="multipart/form-data")
        assert recibida.status_code == codigo
        assert recibida.is_json
        assert "detalle interno" not in recibida.get_data(as_text=True)


def test_entorno_noLlevaSecretosDeLaAplicacion(monkeypatch, suplantarProceso):
    monkeypatch.setenv("SECRET_KEY", "secreto-de-prueba")
    monkeypatch.setenv("AJUSTES_PASSWORD", "secreto-de-prueba")
    suplantarProceso(_responder("dict(os.environ)", "import os"))
    assert "secreto-de-prueba" not in sandbox.ejecutar("generarHashes", b"x").values()


def test_directorioTemporal_propioYBorradoAlTerminar(suplantarProceso):
    suplantarProceso(_responder("[os.getcwd(), tempfile.gettempdir()]", "import os, tempfile; open('resto.txt', 'w').close()"))
    directorioActual, directorioTemporal = sandbox.ejecutar("generarHashes", b"x")
    assert os.path.basename(directorioActual).startswith("webtools-")
    assert os.path.basename(directorioActual) == os.path.basename(directorioTemporal)
    assert not os.path.exists(directorioActual)


def test_todasLasRutasPasanPorElProcesoAislado(cliente, monkeypatch):
    """Ninguna herramienta, tampoco una futura, puede leer el archivo dentro del servidor."""
    lanzamientos = []

    def lanzarFalso(nombreHerramienta, peticion, plazoSegundos):
        lanzamientos.append(nombreHerramienta)
        raise subprocess.TimeoutExpired("sandbox", plazoSegundos)

    monkeypatch.setattr(sandbox, "_lanzar", lanzarFalso)
    for slug in routes.TOOLS:
        lanzamientos.clear()
        datos = {"archivo": (io.BytesIO(b"contenido"), "a.bin"), "imagen": (io.BytesIO(b"contenido"), "a.png")}
        respuesta = cliente.post(f"/archivos/api/{slug}", data=datos, content_type="multipart/form-data")
        assert respuesta.status_code == 400, slug
        assert len(lanzamientos) == 1, slug


# --- Linux -------------------------------------------------------------------------------

@soloLinux
def test_linux_limitesSeAplican(suplantarProceso):
    suplantarProceso(_responder(
        "[resource.getrlimit(r) for r in (resource.RLIMIT_AS, resource.RLIMIT_CPU, resource.RLIMIT_CORE)]",
        "import resource; from categories.archivos.sandbox_proceso import limitarRecursos; limitarRecursos(512, 7)",
    ))
    assert sandbox.ejecutar("generarHashes", b"x") == [[512 * 1024 * 1024] * 2, [7, 7], [0, 0]]


@soloLinux
def test_linux_memoriaAgotadaNoTumbaElServidor(monkeypatch):
    # entrada de 200 MB con un tope de 256: el proceso no puede ni leerla
    monkeypatch.setattr(Config, "sandboxMemoriaMb", 256)
    with pytest.raises(ValueError):
        sandbox.ejecutar("generarHashes", b"\x00" * (200 * 1024 * 1024))


@soloLinux
def test_linux_noSobreviveNingunDescendiente(suplantarProceso):
    suplantarProceso(_responder(
        "hijo.pid",
        "import os, subprocess\n"
        "from categories.archivos.sandbox_proceso import _anunciarPid; _anunciarPid(int(sys.argv[5]))\n"
        "hijo = subprocess.Popen(['sleep', '300'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)",
    ))
    pidHijo = sandbox.ejecutar("generarHashes", b"x")
    for _ in range(50):
        try:
            with open(f"/proc/{pidHijo}/stat", encoding="ascii") as estado:
                # un zombi ya esta muerto: solo falta que lo recoja el init del contenedor
                if estado.read().rsplit(")", 1)[1].split()[0] == "Z":
                    return
        # ProcessLookupError: desaparecio entre abrir el fichero y leerlo
        except (FileNotFoundError, ProcessLookupError):
            return
        time.sleep(0.1)
    pytest.fail("el proceso hijo sigue vivo")


@soloLinux
def test_linux_sinAislamientoRespeta_exigirAislamiento(monkeypatch, suplantarProceso):
    with open(sandbox_proceso.__file__, encoding="utf-8") as original:
        codigo = original.read()
    averiado = codigo.replace('if __name__ == "__main__":\n', (
        'if __name__ == "__main__":\n'
        "    def _averiar(*_):\n"
        "        from categories.archivos import aislamiento_linux\n"
        "        raise aislamiento_linux.AislamientoError('averia de prueba')\n"
        f"    RAIZ_PROYECTO = {sandbox_proceso.RAIZ_PROYECTO!r}\n"
        "    sys.path.append(RAIZ_PROYECTO)\n"
        "    from categories.archivos import aislamiento_linux\n"
        "    aislamiento_linux.aislar = _averiar\n"
    ))
    assert averiado != codigo
    suplantarProceso(averiado)
    monkeypatch.setattr(Config, "sandboxExigirAislamiento", True)
    with pytest.raises(sandbox.AislamientoNoDisponible):
        sandbox.ejecutar("generarHashes", b"hola")
    monkeypatch.setattr(Config, "sandboxExigirAislamiento", False)
    assert sandbox.ejecutar("generarHashes", b"hola") == logic.generarHashes(b"hola")
