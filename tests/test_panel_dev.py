"""Arranque tolerante a categorias rotas y panel Dev con los errores registrados."""

import sys

import pytest
from flask import Flask

import app as moduloApp
import catalogo
import registro_errores
from app import app, limiter
from config import Config

REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
LOCAL = {"REMOTE_ADDR": "127.0.0.1"}
# paquete que no existe: importarlo falla igual que una categoria con un error de sintaxis
CATEGORIA_ROTA = {"slug": "rota", "blueprint": "rota_inexistente", "nombre": "Rota", "descripcion": "", "imagen": ""}


@pytest.fixture(autouse=True)
def registroLimpio(monkeypatch):
    """Un registro propio por test: los errores de uno no cuentan en el siguiente."""
    registro = registro_errores.RegistroErrores(10)
    monkeypatch.setattr(registro_errores, "registro", registro)
    return registro


@pytest.fixture
def cliente(monkeypatch):
    """Cliente de pruebas sin contrasena de Ajustes y con el limitador reiniciado."""
    monkeypatch.setattr(Config, "ajustesPassword", "")
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def conCategoriaRota(monkeypatch):
    """La app cree que CATEGORIAS incluye una categoria que no llego a cargar al arrancar."""
    monkeypatch.setattr(moduloApp, "CATEGORIAS", [*catalogo.CATEGORIAS, CATEGORIA_ROTA])
    monkeypatch.setattr(catalogo, "CATEGORIAS", [*catalogo.CATEGORIAS, CATEGORIA_ROTA])


def _lanzarError(mensaje: str):
    def vista():
        raise RuntimeError(mensaje)
    return vista


# --- RegistroErrores ---------------------------------------------------------


def _error(mensaje: str) -> RuntimeError:
    try:
        raise RuntimeError(mensaje)
    except RuntimeError as error:
        return error


def test_registro_agrupaRepeticionesDelMismoError():
    registro = registro_errores.RegistroErrores(10)

    assert registro.registrar("arranque", "redes", _error("roto")) is True
    assert registro.registrar("arranque", "redes", _error("roto")) is False

    errores = registro.listar()
    assert len(errores) == 1
    assert errores[0]["veces"] == 2
    assert errores[0]["mensaje"] == "RuntimeError: roto"
    assert "Traceback" in errores[0]["traza"]


def test_registro_descartaElMasAntiguoAlLlenarse():
    registro = registro_errores.RegistroErrores(2)
    for numero in range(3):
        registro.registrar("ejecucion", f"/api/{numero}", _error("x"))

    assert [error["contexto"] for error in registro.listar()] == ["/api/2", "/api/1"]


def test_registro_repeticionPasaASerLaMasReciente():
    registro = registro_errores.RegistroErrores(10)
    registro.registrar("ejecucion", "a", _error("x"))
    registro.registrar("ejecucion", "b", _error("x"))
    registro.registrar("ejecucion", "a", _error("x"))

    assert [error["contexto"] for error in registro.listar()] == ["a", "b"]


def test_registro_limpiar():
    registro = registro_errores.RegistroErrores(10)
    registro.registrar("ejecucion", "a", _error("x"))

    registro.limpiar()

    assert len(registro) == 0 and registro.listar() == []


# --- arranque y catalogo -----------------------------------------------------


def test_registrarCategorias_arrancaSinLaRotaYLaApunta(monkeypatch, registroLimpio):
    criptografia = next(categoria for categoria in catalogo.CATEGORIAS if categoria["slug"] == "criptografia")
    monkeypatch.setattr(moduloApp, "CATEGORIAS", [criptografia, CATEGORIA_ROTA])
    nueva = Flask("prueba")

    moduloApp._registrarCategorias(nueva)

    assert "criptografia" in nueva.blueprints
    assert "rota_inexistente" not in nueva.blueprints
    errores = registroLimpio.listar()
    assert [(error["origen"], error["contexto"]) for error in errores] == [("arranque", "rota")]
    assert "ModuleNotFoundError" in errores[0]["mensaje"]


def test_blueprintDeCategoria_sinBlueprintConEseNombre(monkeypatch):
    import categories.texto.routes as rutasTexto

    # el modulo importa bien, pero su blueprint ya no se llama como la categoria
    monkeypatch.setattr(rutasTexto.textoBp, "name", "otro")

    with pytest.raises(moduloApp.CategoriaSinBlueprint):
        moduloApp._blueprintDeCategoria({"blueprint": "texto"})


def test_catalogo_omiteLaCategoriaRotaYLaApuntaUnaVez(conCategoriaRota, registroLimpio):
    herramientas = catalogo.obtenerHerramientas()
    catalogo.obtenerHerramientas()

    assert herramientas
    assert all(herramienta["categoriaSlug"] != "rota" for herramienta in herramientas)
    errores = registroLimpio.listar()
    assert len(errores) == 1
    assert errores[0]["origen"] == "catalogo" and errores[0]["veces"] == 2
    entradaRota = next(entrada for entrada in catalogo.obtenerCatalogo() if entrada["slug"] == "rota")
    assert entradaRota["herramientas"] == 0


def test_portadaFuncionaConUnaCategoriaSinCargar(cliente, conCategoriaRota):
    respuesta = cliente.get("/")

    assert respuesta.status_code == 200
    assert "rota_inexistente" not in respuesta.get_data(as_text=True)


def test_healthzInformaDeLaAppDegradada(cliente, conCategoriaRota):
    respuesta = cliente.get("/healthz")

    assert respuesta.status_code == 503
    cuerpo = respuesta.get_json()
    assert cuerpo["estado"] == "degradado"
    assert cuerpo["categoriasNoCargadas"] == ["rota"]
    assert cuerpo["herramientas"] > 0


def test_healthzSinCategoriasRotasSigueOk(cliente):
    respuesta = cliente.get("/healthz")

    assert respuesta.status_code == 200
    assert "categoriasNoCargadas" not in respuesta.get_json()


# --- errores en ejecucion y API del panel -----------------------------------


def test_falloDeHerramientaQuedaEnElRegistro(cliente, monkeypatch, registroLimpio):
    monkeypatch.setitem(app.view_functions, "apiVersion", _lanzarError("fallo de prueba"))

    respuesta = cliente.get("/api/ajustes/version", environ_base=LOCAL)

    assert respuesta.status_code == 500
    # al navegador solo llega el mensaje generico; la traza se queda en el panel Dev
    assert "fallo de prueba" not in respuesta.get_data(as_text=True)
    errores = registroLimpio.listar()
    assert [(error["origen"], error["contexto"]) for error in errores] == [("ejecucion", "/api/ajustes/version")]


def test_apiErroresDevEnLocalListaYLimpia(cliente, conCategoriaRota, registroLimpio):
    registroLimpio.registrar("ejecucion", "/api/x", _error("x"))

    cuerpo = cliente.get("/api/dev/errores", environ_base=LOCAL).get_json()
    assert cuerpo["errores"][0]["contexto"] == "/api/x"
    assert cuerpo["categoriasNoCargadas"] == ["rota"]

    assert cliente.post("/api/dev/errores/limpiar", environ_base=LOCAL).status_code == 200
    assert cliente.get("/api/dev/errores", environ_base=LOCAL).get_json()["errores"] == []


def test_apiErroresDevCerradaDesdeLaRedSinSesion(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")

    assert cliente.get("/api/dev/errores", environ_base=REMOTO).status_code == 401
    assert cliente.post("/api/dev/errores/limpiar", environ_base=REMOTO).status_code == 401


def test_botonDevSoloParaElAdministrador(cliente, monkeypatch, registroLimpio):
    registroLimpio.registrar("ejecucion", "/api/x", _error("x"))

    local = cliente.get("/", environ_base=LOCAL).get_data(as_text=True)
    assert 'id="botonDev"' in local and 'id="contadorDev"' in local

    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    remoto = cliente.get("/", environ_base=REMOTO).get_data(as_text=True)
    assert 'id="botonDev"' not in remoto and "ventanaDev" not in remoto


# --- errores de JavaScript del navegador -------------------------------------

URL_NAVEGADOR = "/api/dev/errores/navegador"


def test_errorNavegadorQuedaEnElRegistro(cliente, registroLimpio):
    datos = {"contexto": "/ - /static/js/x.js:3:7", "mensaje": "TypeError: x is undefined", "traza": "at f (x.js:3:7)"}

    respuesta = cliente.post(URL_NAVEGADOR, json=datos, environ_base=LOCAL)

    assert respuesta.status_code == 200 and respuesta.get_json() == {"total": 1}
    error = registroLimpio.listar()[0]
    assert (error["origen"], error["contexto"], error["mensaje"], error["traza"]) == (
        "navegador", datos["contexto"], datos["mensaje"], datos["traza"],
    )


def test_errorNavegadorRepetidoSumaVeces(cliente, registroLimpio):
    datos = {"contexto": "/", "mensaje": "Error: x", "traza": ""}

    cliente.post(URL_NAVEGADOR, json=datos, environ_base=LOCAL)
    cliente.post(URL_NAVEGADOR, json=datos, environ_base=LOCAL)

    errores = registroLimpio.listar()
    assert len(errores) == 1 and errores[0]["veces"] == 2


def test_errorNavegadorSeRecortaASusTopes(cliente, registroLimpio):
    datos = {"contexto": "c" * 5000, "mensaje": "m" * 5000, "traza": "t" * 50000}

    cliente.post(URL_NAVEGADOR, json=datos, environ_base=LOCAL)

    error = registroLimpio.listar()[0]
    assert len(error["contexto"]) == moduloApp.MAX_CARACTERES_CONTEXTO_JS
    assert len(error["mensaje"]) == moduloApp.MAX_CARACTERES_MENSAJE_JS
    assert len(error["traza"]) == moduloApp.MAX_CARACTERES_TRAZA_JS


@pytest.mark.parametrize("cuerpo", [
    ["no", "es", "objeto"],
    {"mensaje": ""},
    {"mensaje": "   "},
    {"mensaje": 42},
    {"mensaje": "x", "traza": {"a": 1}},
])
def test_errorNavegadorMalFormadoResponde400(cliente, registroLimpio, cuerpo):
    respuesta = cliente.post(URL_NAVEGADOR, json=cuerpo, environ_base=LOCAL)

    assert respuesta.status_code == 400
    assert len(registroLimpio) == 0


def test_errorNavegadorCerradoDesdeLaRedSinSesion(cliente, monkeypatch, registroLimpio):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")

    respuesta = cliente.post(URL_NAVEGADOR, json={"mensaje": "x"}, environ_base=REMOTO)

    assert respuesta.status_code == 401
    assert len(registroLimpio) == 0


def test_errorNavegadorDesdeOtraWebRechazado(cliente, registroLimpio):
    respuesta = cliente.post(
        URL_NAVEGADOR, json={"mensaje": "x"}, environ_base=LOCAL, headers={"Origin": "https://otra.example"},
    )

    assert respuesta.status_code == 403
    assert len(registroLimpio) == 0


def test_scriptDeErroresSoloParaElAdministrador(cliente, monkeypatch):
    local = cliente.get("/", environ_base=LOCAL).get_data(as_text=True)
    assert "js/errores-navegador.js" in local
    # en el <head>, antes que los demas scripts, para no perder errores tempranos
    assert local.index("js/errores-navegador.js") < local.index("</head>")

    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    remoto = cliente.get("/", environ_base=REMOTO).get_data(as_text=True)
    assert "errores-navegador.js" not in remoto


def test_recargar_conElSandboxSinCargarNoFalla(monkeypatch):
    """Con Archivos rota desde el arranque, recargar tiene que seguir funcionando."""
    monkeypatch.setattr(catalogo, "_modulosDeCategoria", lambda categoria: [])
    # None en sys.modules: no esta cargado y volver a importarlo lanza ImportError
    monkeypatch.setitem(sys.modules, "categories.archivos.sandbox", None)

    assert catalogo.recargarHerramientas()["errores"] == []
