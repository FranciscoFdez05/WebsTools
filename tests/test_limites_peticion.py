"""Limites segun quien hace la peticion: root no tiene cuotas y los demas, las de Ajustes."""

import io
import re
import subprocess
from pathlib import Path

import pytest
from PIL import Image

import ajustes_limites
import cuentas
import limites_peticion
from app import app, limiter
from categories.archivos import sandbox
from config import BYTES_POR_MB, SUBIDA_MAXIMA_CONFIGURABLE_MB, Config

REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
PASSWORD_ADMIN = "secreta-de-env"
PASSWORD_CUENTA = "clave-de-ana-1"
RUTA_HASHES = "/archivos/api/generar-hashes"
RUTA_TEXTO = "/texto/api/codificar"
# las dimensiones en pixeles del DNG de iPhone que el limite fijo de 40 MP rechazaba
DIMENSIONES_48_MP = (8064, 6048)


@pytest.fixture(autouse=True)
def conPassword(monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", PASSWORD_ADMIN)


@pytest.fixture
def anonimo():
    """Cliente sin sesion, con el limitador reiniciado."""
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _entrar(cliente, usuario: str, password: str):
    respuesta = cliente.post("/ajustes/acceso", data={"usuario": usuario, "password": password}, environ_base=REMOTO)
    assert respuesta.status_code == 302
    return cliente


@pytest.fixture
def root(anonimo):
    """Cliente con sesion de administrador."""
    return _entrar(anonimo, "root", PASSWORD_ADMIN)


@pytest.fixture
def ana(anonimo):
    """Cliente con la sesion de una cuenta normal."""
    cuentas.crearCuenta("ana", PASSWORD_CUENTA, 100)
    return _entrar(anonimo, "ana", PASSWORD_CUENTA)


def _subir(cliente, contenido: bytes, ruta: str = RUTA_HASHES, nombre: str = "a.bin", **opciones):
    return cliente.post(
        ruta, data={"archivo": (io.BytesIO(contenido), nombre)}, content_type="multipart/form-data",
        environ_base=REMOTO, **opciones,
    )


@pytest.fixture
def pngDe48Mp() -> bytes:
    buffer = io.BytesIO()
    Image.new("1", DIMENSIONES_48_MP).save(buffer, "PNG")
    return buffer.getvalue()


# --- subida ------------------------------------------------------------------------------------

def test_subida_rootPasaDelLimiteGlobal(root, monkeypatch):
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 1000)
    assert _subir(root, b"x" * 5000).status_code == 200


def test_subida_laCuentaNoPasaDelLimiteGlobal(ana, monkeypatch):
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 1000)
    assert _subir(ana, b"x" * 5000).status_code == 413


def test_subida_passwordPorBasicNoQuitaLosLimites(anonimo, monkeypatch):
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 1000)
    assert _subir(anonimo, b"x" * 5000, auth=("root", PASSWORD_ADMIN)).status_code == 413


def test_subida_alSalirRootVuelveATenerLimites(root, monkeypatch):
    monkeypatch.setitem(app.config, "MAX_CONTENT_LENGTH", 1000)
    root.post("/ajustes/salir", environ_base=REMOTO)
    assert _subir(root, b"x" * 5000).status_code == 413


# --- caracteres y peticiones -------------------------------------------------------------------

def test_caracteres_soloRootPasaDelMaximo(anonimo, monkeypatch):
    monkeypatch.setattr(Config, "maxCaracteresCampo", 10)
    peticion = {"json": {"texto": "a" * 50}, "environ_base": REMOTO}

    assert anonimo.post(RUTA_TEXTO, **peticion).status_code == 400
    _entrar(anonimo, "root", PASSWORD_ADMIN)
    assert anonimo.post(RUTA_TEXTO, **peticion).status_code == 200


def test_caracteres_formularioDeRootSinElTopeDeWerkzeug(root):
    respuesta = root.post(
        RUTA_TEXTO, data={"texto": "a" * 600_000}, content_type="multipart/form-data", environ_base=REMOTO,
    )
    assert respuesta.status_code == 200


def test_peticiones_soloRootNoTieneCupo(anonimo, monkeypatch):
    monkeypatch.setattr(Config, "rateLimitDefecto", "2 per minute")

    def estados():
        return [anonimo.post(RUTA_TEXTO, json={"texto": "a"}, environ_base=REMOTO).status_code for _ in range(4)]

    assert estados() == [200, 200, 429, 429]
    _entrar(anonimo, "root", PASSWORD_ADMIN)
    assert estados() == [200] * 4


def test_peticiones_rootConservaElLimiteDelCambioDePassword(root):
    datos = {"actual": "mala", "nueva": "nueva-clave-1", "repetida": "nueva-clave-1"}
    estados = [root.post("/api/ajustes/password", json=datos, environ_base=REMOTO).status_code for _ in range(7)]
    assert estados == [400] * 6 + [429]


# --- sandbox -----------------------------------------------------------------------------------

@pytest.fixture
def lanzamiento(monkeypatch) -> dict:
    """Recoge con que limites se lanzaria el analisis, sin ejecutarlo."""
    recogido = {}

    def lanzarFalso(nombreHerramienta, peticion, plazoSegundos):
        cabecera, _ = sandbox.decodificarMensaje(peticion)
        recogido.update(
            plazo=plazoSegundos, memoria=sandbox._memoriaPara(nombreHerramienta), pixeles=cabecera["maxPixeles"],
        )
        raise subprocess.TimeoutExpired("sandbox", plazoSegundos)

    monkeypatch.setattr(sandbox, "_lanzar", lanzarFalso)
    return recogido


def test_sandbox_rootSinMemoriaPlazoNiPixeles(root, lanzamiento):
    _subir(root, b"x")
    assert lanzamiento == {
        "plazo": limites_peticion.PLAZO_SIN_LIMITE_SEGUNDOS, "memoria": limites_peticion.MEMORIA_SIN_LIMITE_MB, "pixeles": None,
    }


def test_sandbox_laCuentaUsaLosDeAjustes(ana, lanzamiento, monkeypatch):
    monkeypatch.setattr(Config, "maxMegapixeles", 7)
    _subir(ana, b"x")
    assert lanzamiento == {"plazo": Config.sandboxPlazoSegundos, "memoria": Config.sandboxMemoriaMb, "pixeles": 7_000_000}


def test_sandbox_fueraDeUnaPeticionSeAplicanLosLimites():
    assert limites_peticion.memoriaSandboxMb() == Config.sandboxMemoriaMb


def test_sandbox_elTopePropioDeLaHerramientaValeTambienParaRoot(root):
    with root:
        root.get("/", environ_base=REMOTO)
        assert limites_peticion.sinLimites()
        assert sandbox._memoriaPara("probarRegex") == 512


def test_sandbox_laRespuestaPuedeSerTanGrandeComoLoSubido(monkeypatch):
    monkeypatch.setattr(sandbox, "MAX_BYTES_FICHERO", 10)
    assert sandbox._leerRespuesta(io.BytesIO(b"x" * 100), bytesPeticion=60) == b"x" * 100
    with pytest.raises(ValueError):
        sandbox._leerRespuesta(io.BytesIO(b"x" * 100), bytesPeticion=20)


# --- megapixeles (en el proceso aislado de verdad) ---------------------------------------------

def _abrirEnSandbox(imagen: bytes) -> str:
    """Mensaje con el que termina el analisis de una imagen sin nada oculto."""
    with pytest.raises(ValueError) as error:
        sandbox.ejecutar("extraerArchivoDeImagen", imagen, "")
    return str(error.value)


def test_megapixeles_laFotoDe48MpCabeEnElValorPorDefecto(pngDe48Mp):
    assert "No se pudo abrir la imagen" not in _abrirEnSandbox(pngDe48Mp)


def test_megapixeles_seRechazaPorEncimaDelLimite(pngDe48Mp, monkeypatch):
    monkeypatch.setattr(Config, "maxMegapixeles", 40)
    assert "No se pudo abrir la imagen" in _abrirEnSandbox(pngDe48Mp)


# --- maximos configurables ---------------------------------------------------------------------

def test_ajustes_admitenSubidasDeGigasYMasCaracteres():
    ajustes_limites.guardarLimites({"maxUploadMb": 4096, "maxCaracteresCampo": 10_000_000_000})
    assert Config.maxContentLength == 4096 * BYTES_POR_MB
    assert cuentas.crearCuenta("luis", PASSWORD_CUENTA, 4096).limiteSubidaMb == 4096


def test_ajustes_elFormularioDeCuentasUsaElMismoMaximo(root):
    pagina = root.get("/ajustes", environ_base=REMOTO).get_data(as_text=True)
    assert re.search(rf'id="limiteCuentaNueva"[^>]*max="{SUBIDA_MAXIMA_CONFIGURABLE_MB}"', pagina)


# --- acceso directo a los limites --------------------------------------------------------------

def test_paginaHerramienta_soloElAdminTieneElAccesoALosLimites(anonimo):
    ruta = "/archivos/ver-metadatos"
    assert "data-limites-url" not in anonimo.get(ruta, environ_base=REMOTO).get_data(as_text=True)

    _entrar(anonimo, "root", PASSWORD_ADMIN)
    pagina = anonimo.get(ruta, environ_base=REMOTO).get_data(as_text=True)
    assert 'data-limites-url="/ajustes#limites"' in pagina
    assert 'data-sin-limites="true"' in pagina


def test_docker_laMemoriaDelContenedorSeConfiguraPorEntorno():
    compose = Path(app.root_path, "docker-compose.yml").read_text(encoding="utf-8")
    assert "mem_limit: ${WEBTOOLS_MEM_LIMIT:-2g}" in compose
