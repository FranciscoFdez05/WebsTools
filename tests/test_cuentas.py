"""Cuentas de acceso limitado: servicio, login, permisos, limite de subida y sesion obligatoria."""

import io
import json
import urllib.parse

import pytest

import cuentas
from app import app, limiter
from categories.descargas import logic as logicDescargas
from categories.descargas.routes import textoFirmaVlc
from config import Config

REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
PASSWORD_ADMIN = "secreta-de-env"
PASSWORD_CUENTA = "clave-de-ana-1"
MB = 1024 * 1024


@pytest.fixture
def cliente():
    """Cliente de pruebas con el limitador reiniciado."""
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture(autouse=True)
def conPassword(monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", PASSWORD_ADMIN)


@pytest.fixture
def ana():
    """Cuenta de pruebas con 1 MB de subida."""
    return cuentas.crearCuenta("ana", PASSWORD_CUENTA, 1)


def _entrar(cliente, usuario: str, password: str, siguiente: str = "/ajustes"):
    return cliente.post(
        "/ajustes/acceso", data={"usuario": usuario, "password": password, "siguiente": siguiente}, environ_base=REMOTO,
    )


def _post(cliente, url: str, datos: dict | None = None):
    return cliente.post(url, json=datos or {}, environ_base=REMOTO)


# --- servicio --------------------------------------------------------------------------------

def test_crearCuentaGuardaSoloElHash(ana):
    contenido = cuentas.almacen.ruta.read_text(encoding="utf-8")

    assert PASSWORD_CUENTA not in contenido
    assert json.loads(contenido)["cuentas"][0]["nombre"] == "ana"
    assert cuentas.autenticar("ANA ", PASSWORD_CUENTA) == ana


@pytest.mark.parametrize("nombre", ["root", "admin", "Webstools", "ab", "con espacio", "-empieza", "x" * 33, ""])
def test_nombresNoValidos(nombre):
    with pytest.raises(cuentas.ErrorCuenta):
        cuentas.crearCuenta(nombre, PASSWORD_CUENTA, 10)


@pytest.mark.parametrize("limite", [0, 1048577, True, "10", 1.5, None])
def test_limitesNoValidos(limite):
    with pytest.raises(cuentas.ErrorCuenta):
        cuentas.crearCuenta("luis", PASSWORD_CUENTA, limite)


def test_passwordCortaNoCrea():
    with pytest.raises(cuentas.ErrorCuenta):
        cuentas.crearCuenta("luis", "corta", 10)
    assert cuentas.listarCuentas() == []


def test_nombreDuplicadoNoCrea(ana):
    with pytest.raises(cuentas.ErrorCuenta, match="Ya existe"):
        cuentas.crearCuenta("Ana", "otra-clave-larga", 5)


def test_autenticarFallaConDatosMalos(ana):
    assert cuentas.autenticar("ana", "mala-clave") is None
    assert cuentas.autenticar("nadie", PASSWORD_CUENTA) is None
    assert cuentas.autenticar("ana", None) is None


def test_limiteEfectivoNoPasaDelGlobal(ana, monkeypatch):
    cuentas.cambiarLimite("ana", 500)
    monkeypatch.setattr(Config, "maxUploadMb", 100)

    assert cuentas.listarCuentas()[0]["limiteEfectivoMb"] == 100


def test_operacionesSobreCuentaInexistente():
    for operacion in (
        lambda: cuentas.borrarCuenta("nadie"),
        lambda: cuentas.cambiarLimite("nadie", 5),
        lambda: cuentas.restablecerPassword("nadie", "clave-larga-nueva"),
    ):
        with pytest.raises(cuentas.ErrorCuenta, match="No existe"):
            operacion()


def test_almacenRotoSeTrataComoVacio(tmp_path):
    ruta = tmp_path / "cuentas.json"
    ruta.write_text("{roto", encoding="utf-8")

    estado = cuentas.AlmacenCuentas(ruta).leer()

    assert estado.cuentas == {} and estado.exigirSesion is False


def test_entradaMalFormadaSeIgnora(tmp_path):
    ruta = tmp_path / "cuentas.json"
    ruta.write_text(json.dumps({"exigirSesion": True, "cuentas": [{"nombre": "x"}]}), encoding="utf-8")

    estado = cuentas.AlmacenCuentas(ruta).leer()

    assert estado.cuentas == {} and estado.exigirSesion is True


# --- login y permisos ------------------------------------------------------------------------

def test_cuentaEntraYVaAlInicioEnVezDeAjustes(cliente, ana):
    respuesta = _entrar(cliente, "ana", PASSWORD_CUENTA)

    assert respuesta.status_code == 302
    assert respuesta.headers["Location"].endswith("/")
    assert '<strong class="nombreSesion">ana</strong>' in cliente.get("/", environ_base=REMOTO).get_data(as_text=True)


def test_cuentaNoAbreAjustesNiSusApis(cliente, ana):
    _entrar(cliente, "ana", PASSWORD_CUENTA)

    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 302
    assert cliente.get("/api/ajustes/cuentas", environ_base=REMOTO).status_code == 401
    assert _post(cliente, "/api/ajustes/cuentas", {"nombre": "intruso", "password": "x" * 10, "limiteSubidaMb": 5}).status_code == 401
    assert _post(cliente, "/api/ajustes/cuentas/exigir", {"exigir": False}).status_code == 401


def test_cuentaConPasswordMalaNoEntra(cliente, ana):
    respuesta = _entrar(cliente, "ana", "mala-clave")

    assert respuesta.status_code == 401
    assert "Usuario o contrasena incorrectos" in respuesta.get_data(as_text=True)


@pytest.mark.parametrize("usuario", ["root", "admin", "webstools", ""])
def test_adminEntraConSuNombreOElAntiguo(cliente, usuario):
    respuesta = _entrar(cliente, usuario, PASSWORD_ADMIN)

    assert respuesta.status_code == 302
    pagina = cliente.get("/", environ_base=REMOTO).get_data(as_text=True)
    assert '<strong class="nombreSesion">root</strong>' in pagina
    assert "Gestionar cuentas" in pagina


def test_sinSesionNoHayChip(cliente):
    assert "chipSesion" not in cliente.get("/", environ_base=REMOTO).get_data(as_text=True)


def test_entrarComoAdminCierraLaCuenta(cliente, ana):
    _entrar(cliente, "ana", PASSWORD_CUENTA)
    _entrar(cliente, "root", PASSWORD_ADMIN)

    pagina = cliente.get("/", environ_base=REMOTO).get_data(as_text=True)
    assert 'class="nombreSesion">root<' in pagina and 'class="nombreSesion">ana<' not in pagina


def test_salirCierraLaSesionDeCuenta(cliente, ana):
    _entrar(cliente, "ana", PASSWORD_CUENTA)

    cliente.post("/ajustes/salir", environ_base=REMOTO)

    assert "chipSesion" not in cliente.get("/", environ_base=REMOTO).get_data(as_text=True)


@pytest.mark.parametrize("cambio", [
    lambda: cuentas.borrarCuenta("ana"),
    lambda: cuentas.restablecerPassword("ana", "clave-nueva-larga"),
])
def test_borrarOCambiarPasswordInvalidaLaSesion(cliente, ana, cambio):
    _entrar(cliente, "ana", PASSWORD_CUENTA)

    cambio()

    assert "Conectado como" not in cliente.get("/", environ_base=REMOTO).get_data(as_text=True)


# --- mantener la sesion iniciada -------------------------------------------------------------

def _caducidadCookie(respuesta) -> bool:
    """True si la cookie de sesion lleva fecha, es decir, si sobrevive a cerrar el navegador."""
    cookies = [valor for valor in respuesta.headers.getlist("Set-Cookie") if valor.startswith("session=")]
    assert len(cookies) == 1
    return "Expires=" in cookies[0]


@pytest.mark.parametrize("usuario, password", [("root", PASSWORD_ADMIN), ("ana", PASSWORD_CUENTA)])
@pytest.mark.parametrize("extra, recuerda", [({"recordar": ["0", "1"]}, True), ({"recordar": "0"}, False), ({}, True)])
def test_mantenerSesionDecideSiLaCookieCaduca(cliente, ana, usuario, password, extra, recuerda):
    respuesta = cliente.post("/ajustes/acceso", data={"usuario": usuario, "password": password, **extra}, environ_base=REMOTO)

    assert respuesta.status_code == 302
    assert _caducidadCookie(respuesta) is recuerda


def test_mantenerSesionVieneMarcadaYConservaLoElegidoTrasUnError(cliente):
    casillaMarcada = 'name="recordar" value="1" checked'

    assert casillaMarcada in cliente.get("/ajustes/acceso", environ_base=REMOTO).get_data(as_text=True)
    fallida = cliente.post(
        "/ajustes/acceso", data={"usuario": "root", "password": "mala-clave", "recordar": "0"}, environ_base=REMOTO,
    )
    assert fallida.status_code == 401
    assert casillaMarcada not in fallida.get_data(as_text=True)


@pytest.mark.parametrize("extra, recuerda", [({"recordar": ["0", "1"]}, True), ({"recordar": "0"}, False), ({}, True)])
def test_cambiarPasswordConservaMantenerSesion(cliente, extra, recuerda):
    cliente.post("/ajustes/acceso", data={"usuario": "root", "password": PASSWORD_ADMIN, **extra}, environ_base=REMOTO)

    datos = {"actual": PASSWORD_ADMIN, "nueva": "otra-clave-larga", "repetida": "otra-clave-larga"}
    respuesta = _post(cliente, "/api/ajustes/password", datos)

    assert respuesta.status_code == 200
    assert _caducidadCookie(respuesta) is recuerda


def test_accesoSinEnlaceAlInicioConSesionObligatoria(cliente, ana):
    assert "Volver al inicio" in cliente.get("/ajustes/acceso", environ_base=REMOTO).get_data(as_text=True)

    cuentas.fijarExigirSesion(True)

    assert "Volver al inicio" not in cliente.get("/ajustes/acceso", environ_base=REMOTO).get_data(as_text=True)


# --- API de gestion --------------------------------------------------------------------------

def test_adminGestionaCuentasPorLaApi(cliente):
    _entrar(cliente, "root", PASSWORD_ADMIN)

    creada = _post(cliente, "/api/ajustes/cuentas", {"nombre": "Luis", "password": "clave-de-luis", "limiteSubidaMb": 20})
    assert creada.status_code == 200
    assert creada.get_json()["cuentas"][0] == {**creada.get_json()["cuentas"][0], "nombre": "luis", "limiteSubidaMb": 20}
    assert "hashPassword" not in creada.get_json()["cuentas"][0]

    assert _post(cliente, "/api/ajustes/cuentas/luis/limite", {"limiteSubidaMb": 7}).get_json()["cuentas"][0]["limiteSubidaMb"] == 7
    assert _post(cliente, "/api/ajustes/cuentas/luis/password", {"password": "otra-clave-luis"}).status_code == 200
    assert cuentas.autenticar("luis", "otra-clave-luis") is not None
    assert _post(cliente, "/api/ajustes/cuentas/luis/borrar").get_json()["cuentas"] == []


def test_apiDevuelveErrorDeValidacionComo400(cliente):
    _entrar(cliente, "root", PASSWORD_ADMIN)

    respuesta = _post(cliente, "/api/ajustes/cuentas", {"nombre": "admin", "password": "clave-larga-1", "limiteSubidaMb": 5})

    assert respuesta.status_code == 400
    assert "reservado" in respuesta.get_json()["error"]


# --- limite de subida ------------------------------------------------------------------------

def _subir(cliente, megas: float):
    # sin campo "archivo": si pasa el limite la herramienta responde 400 sin tocar el sandbox
    datos = {"otro": (io.BytesIO(b"0" * int(megas * MB)), "x.bin")}
    return cliente.post("/archivos/api/verificar-hash", data=datos, content_type="multipart/form-data", environ_base=REMOTO)


def test_cuentaNoPasaDeSuLimiteDeSubida(cliente, ana):
    _entrar(cliente, "ana", PASSWORD_CUENTA)

    respuesta = _subir(cliente, 1.5)

    assert respuesta.status_code == 413
    assert "tu cuenta (1 MB)" in respuesta.get_json()["error"]
    assert _subir(cliente, 0.5).status_code == 400


def test_sinCuentaSeAplicaElLimiteGlobal(cliente, ana):
    assert _subir(cliente, 1.5).status_code == 400


# --- inicio de sesion obligatorio ------------------------------------------------------------

@pytest.fixture
def exigir(ana):
    cuentas.fijarExigirSesion(True)


def test_exigirSesionRedirigeYRechazaApis(cliente, exigir):
    pagina = cliente.get("/descargas/", environ_base=REMOTO)
    assert pagina.status_code == 302
    assert "/ajustes/acceso?siguiente=/descargas/" in pagina.headers["Location"]

    api = _post(cliente, "/texto/api/generar-uuid")
    assert api.status_code == 401 and api.is_json


def test_exigirSesionDejaAbiertoLoImprescindible(cliente, exigir):
    assert cliente.get("/healthz", environ_base=REMOTO).status_code in (200, 503)
    assert cliente.get("/ajustes/acceso", environ_base=REMOTO).status_code == 200
    assert cliente.get("/static/css/style.css", environ_base=REMOTO).status_code == 200


def test_exigirSesionDejaPasarCuentaYAdmin(cliente, exigir):
    _entrar(cliente, "ana", PASSWORD_CUENTA)
    assert cliente.get("/", environ_base=REMOTO).status_code == 200

    otro = app.test_client()
    _entrar(otro, "root", PASSWORD_ADMIN)
    assert otro.get("/", environ_base=REMOTO).status_code == 200


def test_exigirSesionDesactivadoDejaEntrarSinCuenta(cliente, ana):
    assert cliente.get("/", environ_base=REMOTO).status_code == 200


def test_streamVlcSinSesionNecesitaFirma(cliente, exigir, monkeypatch):
    # el gate deja pasar con firma valida; la extraccion falla a proposito para no salir a la red
    def extraerFalso(url, calidad):
        raise ValueError("sin red en los tests")

    monkeypatch.setattr(logicDescargas, "extraerInfoVideo", extraerFalso)
    url, calidad = "https://video.example/v", "720"
    firma = cuentas.firmar(textoFirmaVlc(url, calidad))

    sinFirma = cliente.get("/descargas/vlc", query_string={"url": url, "calidad": calidad}, environ_base=REMOTO)
    otraUrl = cliente.get("/descargas/vlc", query_string={"url": url + "x", "calidad": calidad, "firma": firma}, environ_base=REMOTO)
    conFirma = cliente.get("/descargas/vlc", query_string={"url": url, "calidad": calidad, "firma": firma}, environ_base=REMOTO)

    assert sinFirma.status_code == 401
    assert otraUrl.status_code == 401
    assert conFirma.status_code == 400


def test_enlaceVlcGeneradoConSesionObligatoriaLlevaFirmaValida(cliente, exigir, monkeypatch):
    monkeypatch.setattr(logicDescargas, "obtenerUrlDirecta", lambda url, calidad: {"calidad": "720p", "titulo": "t"})
    _entrar(cliente, "ana", PASSWORD_CUENTA)

    urlVlc = _post(cliente, "/descargas/api/url-directa-video", {"url": "https://youtu.be/abc", "calidad": "720p"}).get_json()["urlVlc"]
    parametros = urllib.parse.parse_qs(urllib.parse.urlsplit(urlVlc).query)

    assert cuentas.firmaValida(textoFirmaVlc("https://youtu.be/abc", "720p"), parametros["firma"][0])
