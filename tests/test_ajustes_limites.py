"""Limites editables desde Ajustes > Limites: validacion, persistencia y aplicacion en caliente."""

import io
import json

import pytest

import ajustes_limites
from app import app, limiter
from categories.utilidades import streams_vlc
from config import BYTES_POR_MB, Config, leerLimitesWeb

LOCAL = {"REMOTE_ADDR": "127.0.0.1"}
REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
LIMITE_SUBIDA = ajustes_limites.LIMITES_POR_CLAVE["maxUploadMb"]
LIMITE_PUERTOS = ajustes_limites.LIMITES_POR_CLAVE["maxPuertos"]
LIMITE_RATE = ajustes_limites.LIMITES_POR_CLAVE["rateLimitDefecto"]


@pytest.fixture
def cliente(monkeypatch):
    """Cliente de pruebas sin contrasena de Ajustes (se entra desde 127.0.0.1)."""
    monkeypatch.setattr(Config, "ajustesPassword", "")
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def configIni(tmp_path, monkeypatch):
    """config.ini de prueba con valores conocidos, para no depender del real."""
    ruta = tmp_path / "config.ini"
    ruta.write_text("[app]\nmaxUploadMb = 64\n[limites]\nrateLimitDefecto = 20 per minute\n", encoding="utf-8")
    original = ajustes_limites.valorDeConfigIni
    monkeypatch.setattr(ajustes_limites, "valorDeConfigIni", lambda limite, r=str(ruta): original(limite, r))
    return ruta


# --- validacion --------------------------------------------------------------------------

@pytest.mark.parametrize("valor, esperado", [(64, 64), ("128", 128), (1, 1), (1048576, 1048576)])
def test_validar_enteroDentroDeRango_loNormaliza(valor, esperado):
    assert ajustes_limites.validar(LIMITE_SUBIDA, valor) == esperado


@pytest.mark.parametrize("valor", [0, 1048577, -5, "abc", "", None, True, 1.5, [], {}])
def test_validar_enteroNoValido_lanzaErrorLimite(valor):
    with pytest.raises(ajustes_limites.ErrorLimite):
        ajustes_limites.validar(LIMITE_SUBIDA, valor)


def test_validar_rateLimitValido_quitaEspacios():
    assert ajustes_limites.validar(LIMITE_RATE, "  30 per minute ") == "30 per minute"


@pytest.mark.parametrize("valor", ["", "   ", "muchas por minuto", 20, None, ";".join(["1 per minute"] * 10)])
def test_validar_rateLimitNoValido_lanzaErrorLimite(valor):
    with pytest.raises(ajustes_limites.ErrorLimite):
        ajustes_limites.validar(LIMITE_RATE, valor)


def test_valorDeConfigIni_sinClaveUsaElPorDefecto(tmp_path):
    ruta = tmp_path / "config.ini"
    ruta.write_text("[app]\n", encoding="utf-8")
    assert ajustes_limites.valorDeConfigIni(LIMITE_SUBIDA, str(ruta)) == LIMITE_SUBIDA.porDefecto


def test_valorDeConfigIni_valorRotoUsaElPorDefecto(tmp_path):
    ruta = tmp_path / "config.ini"
    ruta.write_text("[app]\nmaxUploadMb = mucho\n", encoding="utf-8")
    assert ajustes_limites.valorDeConfigIni(LIMITE_SUBIDA, str(ruta)) == LIMITE_SUBIDA.porDefecto


# --- guardar y restablecer ---------------------------------------------------------------

def test_guardarLimites_aplicaEnConfigYGuardaSoloLoDistintoDeConfigIni(configIni):
    ajustes_limites.guardarLimites({"maxUploadMb": 300, "rateLimitDefecto": "20 per minute"})

    assert Config.maxUploadMb == 300
    assert Config.maxContentLength == 300 * BYTES_POR_MB
    # el rate limit es igual al de config.ini: no se guarda, para que siga mandando config.ini
    assert ajustes_limites.almacen.leer() == {"app": {"maxUploadMb": 300}}


def test_guardarLimites_igualAConfigIniQuitaLaSobrescritura(configIni):
    ajustes_limites.guardarLimites({"maxUploadMb": 300})
    ajustes_limites.guardarLimites({"maxUploadMb": 64})

    assert Config.maxUploadMb == 64
    assert not ajustes_limites.almacen.ruta.exists()


def test_guardarLimites_unValorMaloNoGuardaNinguno(configIni):
    anterior = Config.maxUploadMb
    with pytest.raises(ajustes_limites.ErrorLimite):
        ajustes_limites.guardarLimites({"maxUploadMb": 300, "maxPuertos": 0})

    assert Config.maxUploadMb == anterior
    assert ajustes_limites.almacen.leer() == {}


def test_guardarLimites_claveDesconocidaSeRechaza():
    with pytest.raises(ajustes_limites.ErrorLimite, match="desconocidos"):
        ajustes_limites.guardarLimites({"secretKey": "x"})


def test_guardarLimites_avisaDeLosQueNecesitanRecarga(configIni):
    otroValor = Config.maxPuertos + 1
    assert ajustes_limites.guardarLimites({"maxPuertos": otroValor}) == ["maxPuertos"]
    # mismo valor otra vez: nada pendiente
    assert ajustes_limites.guardarLimites({"maxPuertos": otroValor}) == []


def test_restablecerLimites_vuelveAConfigIniYBorraElArchivo(configIni):
    ajustes_limites.guardarLimites({"maxUploadMb": 300})

    ajustes_limites.restablecerLimites()

    assert Config.maxUploadMb == 64
    assert not ajustes_limites.almacen.ruta.exists()


def test_archivoGuardadoLoLeeConfigAlArrancar(configIni):
    ajustes_limites.guardarLimites({"maxUploadMb": 300})

    assert leerLimitesWeb(str(ajustes_limites.almacen.ruta)) == {"app": {"maxUploadMb": "300"}}


@pytest.mark.parametrize("contenido", ["{roto", "[1, 2]", '"texto"'])
def test_leerLimitesWeb_archivoRotoSeIgnora(tmp_path, contenido):
    ruta = tmp_path / "limites.json"
    ruta.write_text(contenido, encoding="utf-8")
    assert leerLimitesWeb(str(ruta)) == {}


def test_leerLimitesWeb_sinArchivoDevuelveVacio(tmp_path):
    assert leerLimitesWeb(str(tmp_path / "no-existe.json")) == {}


# --- rutas -------------------------------------------------------------------------------

def test_apiGuardarLimites_cambiaElLimiteDeSubidaEnCaliente(cliente, configIni):
    respuesta = cliente.post("/api/ajustes/limites", json={"valores": {"maxUploadMb": 1}}, environ_base=LOCAL)
    assert respuesta.status_code == 200
    assert app.config["MAX_CONTENT_LENGTH"] == BYTES_POR_MB

    datos = {"archivo": (io.BytesIO(b"A" * (BYTES_POR_MB + 1024)), "grande.bin")}
    subida = cliente.post("/archivos/api/generar-hashes", data=datos, content_type="multipart/form-data")

    assert subida.status_code == 413
    assert "1 MB" in subida.get_json()["error"]
    assert "Ajustes > Limites" in subida.get_json()["error"]


def test_apiGuardarLimites_cambiaElMaximoDeStreamsVlc(cliente, configIni):
    cliente.post("/api/ajustes/limites", json={"valores": {"maxStreamsVlc": 9}}, environ_base=LOCAL)
    assert streams_vlc.gestorStreamsVlc.maxStreams == 9


def test_apiGuardarLimites_rateLimitSeAplicaSinReiniciar(cliente, configIni):
    cliente.post("/api/ajustes/limites", json={"valores": {"rateLimitDefecto": "2 per minute"}}, environ_base=LOCAL)
    with app.app_context():
        limiter.reset()

    estados = [
        cliente.post("/texto/api/codificar", json={"texto": "a"}, environ_base=REMOTO).status_code for _ in range(3)
    ]

    assert estados[-1] == 429


def test_apiGuardarLimites_valorNoValidoResponde400(cliente):
    respuesta = cliente.post("/api/ajustes/limites", json={"valores": {"maxUploadMb": 0}}, environ_base=LOCAL)
    assert respuesta.status_code == 400
    assert "entre 1 y 1048576" in respuesta.get_json()["error"]


@pytest.mark.parametrize("cuerpo", [[], {"valores": []}, {"otro": 1}])
def test_apiGuardarLimites_cuerpoMalFormadoResponde400(cliente, cuerpo):
    respuesta = cliente.post("/api/ajustes/limites", json=cuerpo, environ_base=LOCAL)
    assert respuesta.status_code == 400


def test_apiGuardarLimites_avisaDeLaRecarga(cliente, configIni):
    valores = {"maxPuertos": Config.maxPuertos + 1}
    respuesta = cliente.post("/api/ajustes/limites", json={"valores": valores}, environ_base=LOCAL)
    assert "Actualizar herramientas" in respuesta.get_json()["mensaje"]


def test_apiLimites_desdeLaRedSinContrasenaSeRechaza(cliente):
    respuesta = cliente.post("/api/ajustes/limites", json={"valores": {"maxUploadMb": 5}}, environ_base=REMOTO)
    assert respuesta.status_code == 403
    restablecer = cliente.post("/api/ajustes/limites/restablecer", environ_base=REMOTO)
    assert restablecer.status_code == 403


def test_apiRestablecerLimites_devuelveLosValoresDeConfigIni(cliente, configIni):
    cliente.post("/api/ajustes/limites", json={"valores": {"maxUploadMb": 300}}, environ_base=LOCAL)

    respuesta = cliente.post("/api/ajustes/limites/restablecer", environ_base=LOCAL)

    assert respuesta.status_code == 200
    limites = {limite["clave"]: limite for grupo in respuesta.get_json()["grupos"] for limite in grupo["limites"]}
    assert limites["maxUploadMb"]["valor"] == 64
    assert limites["maxUploadMb"]["personalizado"] is False
    assert app.config["MAX_CONTENT_LENGTH"] == 64 * BYTES_POR_MB


def test_paginaAjustes_muestraElPanelDeLimites(cliente):
    pagina = cliente.get("/ajustes", environ_base=LOCAL).get_data(as_text=True)
    assert 'id="formularioLimites"' in pagina
    assert 'name="maxUploadMb"' in pagina
    assert f'value="{Config.maxUploadMb}"' in pagina


# --- fallo al escribir ---------------------------------------------------------------------

class AlmacenSinDisco(ajustes_limites.AlmacenLimites):
    """Almacen que no puede escribir, como con el disco lleno."""

    def guardar(self, datos):
        raise OSError("disco lleno")


@pytest.mark.parametrize("operacion", [
    lambda: ajustes_limites.guardarLimites({"maxUploadMb": 10}),
    ajustes_limites.restablecerLimites,
])
def test_siNoSePuedeGuardar_noSeAplicaNada(tmp_path, monkeypatch, configIni, operacion):
    monkeypatch.setattr(ajustes_limites, "almacen", AlmacenSinDisco(tmp_path / "limites.json"))
    monkeypatch.setattr(Config, "maxUploadMb", 77)

    with pytest.raises(OSError):
        operacion()

    assert Config.maxUploadMb == 77
