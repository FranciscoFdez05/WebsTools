import base64
import io
import re

import pytest

from app import app, limiter
from catalogo import obtenerHerramientas
from config import Config


@pytest.fixture
def cliente():
    # el limitador guarda las cuentas en memoria y vive en el modulo app: sin resetear, cada
    # test heredaria el cupo gastado por el anterior
    with app.app_context():
        limiter.reset()
    return app.test_client()


def test_configuracionLlegaAFlask():
    # Config usa camelCase y Flask solo lee atributos en MAYUSCULAS: hay que pasarle las claves
    # a mano o el limite de subida se queda sin aplicar
    assert app.config["MAX_CONTENT_LENGTH"] == Config.maxContentLength
    assert app.config["SECRET_KEY"] == Config.secretKey


def test_paginaPrincipalListaTodasLasHerramientas(cliente):
    respuesta = cliente.get("/")
    html = respuesta.get_data(as_text=True)

    assert respuesta.status_code == 200
    assert html.count("data-buscable") == len(obtenerHerramientas())


@pytest.mark.parametrize("herramienta", obtenerHerramientas(), ids=lambda h: h["categoriaSlug"] + "/" + h["slug"])
def test_cadaHerramientaTieneSuPagina(cliente, herramienta):
    respuesta = cliente.get(f"/{herramienta['categoriaSlug']}/{herramienta['slug']}")

    assert respuesta.status_code == 200
    assert "formHerramienta" in respuesta.get_data(as_text=True)


def test_paginaHerramientaOfreceAutocompletarYDatosGuardados(cliente):
    html = cliente.get("/redes/cidr").get_data(as_text=True)

    assert 'id="botonAutocompletar"' in html
    assert 'id="barraPreajustes"' in html
    assert "js/preajustes.js" in html


def test_paginaHerramientaMarcaLosCamposSensibles(cliente):
    html = cliente.get("/criptografia/generar-hmac").get_data(as_text=True)

    assert re.search(r'data-campo="claveSecreta"\s+data-sensible="true"', html)
    assert not re.search(r'data-campo="texto"\s+data-sensible', html)


def test_navegarNoGastaElCupoDePeticiones(cliente):
    # el limite global es de 20/minuto: navegar mas de 20 veces no puede dejar fuera al usuario
    codigos = {cliente.get("/redes/").status_code for _ in range(30)}
    codigos.add(cliente.get("/").status_code)

    assert codigos == {200}


def test_ejecutarUnaHerramientaSiGastaCupo(cliente):
    codigos = [cliente.post("/redes/api/validar-ip", json={"ip": "1.1.1.1"}).status_code for _ in range(25)]

    assert codigos[0] == 200
    assert 429 in codigos


def test_limiteAlcanzadoRespondeJsonConRetryAfter(cliente):
    respuesta = None
    for _ in range(25):
        respuesta = cliente.post("/redes/api/validar-ip", json={"ip": "1.1.1.1"})
        if respuesta.status_code == 429:
            break

    assert respuesta.status_code == 429
    assert respuesta.is_json
    assert "Limite de peticiones" in respuesta.get_json()["error"]
    assert int(respuesta.headers["Retry-After"]) > 0


def test_rutaApiInexistenteRespondeJson(cliente):
    respuesta = cliente.post("/redes/api/no-existe")

    assert respuesta.status_code == 404
    assert respuesta.is_json
    assert respuesta.get_json()["codigo"] == 404


def test_paginaInexistenteSigueRespondiendoHtml(cliente):
    respuesta = cliente.get("/no-existe")

    assert respuesta.status_code == 404
    assert not respuesta.is_json


def test_falloInesperadoDeUnaHerramientaRespondeJson(cliente, monkeypatch):
    from categories.redes import logic

    def reventar(*args, **kwargs):
        raise RuntimeError("fallo inesperado")

    monkeypatch.setattr(logic, "validarIp", reventar)
    respuesta = cliente.post("/redes/api/validar-ip", json={"ip": "1.1.1.1"})

    assert respuesta.status_code == 500
    assert respuesta.is_json
    assert "Error interno" in respuesta.get_json()["error"]


def test_subidaMayorQueElLimiteSeRechaza(cliente):
    exceso = Config.maxContentLength + 1024
    datos = {"archivo": (io.BytesIO(b"A" * exceso), "grande.bin")}

    respuesta = cliente.post("/archivos/api/generar-hashes", data=datos, content_type="multipart/form-data")

    assert respuesta.status_code == 413
    assert respuesta.is_json
    assert "tamano maximo" in respuesta.get_json()["error"]


def test_healthzRespondeSinGastarCupo(cliente):
    # lo llama el healthcheck de docker cada 30 s: no puede consumir el limite del usuario
    codigos = {cliente.get("/healthz").status_code for _ in range(30)}

    assert codigos == {200}
    cuerpo = cliente.get("/healthz").get_json()
    assert cuerpo["estado"] == "ok"
    assert cuerpo["herramientas"] == len(obtenerHerramientas())


def test_healthzAvisaSiElCatalogoSeQuedaVacio(cliente, monkeypatch):
    # es lo que distingue "el contenedor esta arriba" de "la aplicacion sirve": docker-update.sh
    # decide con esto si la version nueva ha arrancado o hay que volver a la anterior
    import app as modulo

    monkeypatch.setattr(modulo, "obtenerHerramientas", lambda: [])
    respuesta = cliente.get("/healthz")

    assert respuesta.status_code == 503
    assert respuesta.get_json()["estado"] == "error"


def test_healthzNoRevientaSiElCatalogoFalla(cliente, monkeypatch):
    import app as modulo

    def reventar():
        raise RuntimeError("modulo de categoria roto")

    monkeypatch.setattr(modulo, "obtenerHerramientas", reventar)
    respuesta = cliente.get("/healthz")

    assert respuesta.status_code == 503
    assert respuesta.get_json()["herramientas"] == 0


def test_ajustesSinPasswordSigueAbierto(cliente):
    assert Config.ajustesPassword == ""
    assert cliente.get("/ajustes").status_code == 200


def test_ajustesConPasswordPideAutenticacion(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")

    respuesta = cliente.get("/ajustes")

    # al formulario de acceso, sin WWW-Authenticate (abriria el dialogo del navegador)
    assert respuesta.status_code == 302
    assert "/ajustes/acceso" in respuesta.headers["Location"]
    assert "WWW-Authenticate" not in respuesta.headers


def test_ajustesConPasswordCorrectaEntra(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    credenciales = base64.b64encode(b"webstools:secreta").decode()

    respuesta = cliente.get("/ajustes", headers={"Authorization": f"Basic {credenciales}"})

    assert respuesta.status_code == 200


def test_accionesDeAjustesTambienPidenPassword(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")

    for ruta in (
        "/api/ajustes/actualizar-herramientas",
        "/api/ajustes/actualizar-app",
        "/api/ajustes/actualizar-app-completa",
    ):
        respuesta = cliente.post(ruta)
        assert respuesta.status_code == 401, ruta
        # las rutas de api responden json, que es lo que espera el fetch de la pantalla
        assert respuesta.is_json, ruta

    respuesta = cliente.get("/api/ajustes/actualizacion-estado")
    assert respuesta.status_code == 401
    assert respuesta.is_json


def test_consultarLaVersionNoPidePassword(cliente, monkeypatch):
    # la usa el aviso de la cabecera en todas las paginas y solo devuelve un numero
    import app as modulo

    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    monkeypatch.setattr(modulo, "comprobarActualizacion", lambda forzar=False: {"versionInstalada": "1.0.0"})

    assert cliente.get("/api/ajustes/version").status_code == 200


def test_actualizacionCompletaAceptaLaSolicitud(cliente, monkeypatch):
    import app as modulo

    panelFalso = {
        "aceptada": True, "enMarcha": True, "solicitadaHaceSegundos": 0,
        "vigilanteVisto": False, "ultimoResultado": None,
    }
    monkeypatch.setattr(modulo, "solicitarActualizacion", lambda: panelFalso)

    respuesta = cliente.post("/api/ajustes/actualizar-app-completa")

    assert respuesta.status_code == 200
    assert respuesta.get_json() == panelFalso


def test_actualizacionCompletaYaEnMarchaResponde409(cliente, monkeypatch):
    import app as modulo

    panelFalso = {
        "aceptada": False, "enMarcha": True, "solicitadaHaceSegundos": 5,
        "vigilanteVisto": True, "ultimoResultado": None,
    }
    monkeypatch.setattr(modulo, "solicitarActualizacion", lambda: panelFalso)

    respuesta = cliente.post("/api/ajustes/actualizar-app-completa")

    assert respuesta.status_code == 409
    assert respuesta.get_json() == panelFalso


def test_actualizacionEstadoDevuelveElPanel(cliente, monkeypatch):
    import app as modulo

    panelFalso = {"enMarcha": False, "solicitadaHaceSegundos": None, "vigilanteVisto": True, "ultimoResultado": None}
    monkeypatch.setattr(modulo, "panelActualizacion", lambda: panelFalso)

    respuesta = cliente.get("/api/ajustes/actualizacion-estado")

    assert respuesta.status_code == 200
    assert respuesta.get_json() == panelFalso


def test_paginaDeHerramientaLlevaLosDatosDeRecientes(cliente):
    html = cliente.get("/redes/validar-ip").get_data(as_text=True)

    assert 'id="datosHerramienta"' in html
    assert 'data-categoria="Redes"' in html


def test_consultarLaVersionForzadaSaltaLaCache(cliente, monkeypatch):
    import app as modulo

    llamadas = []
    monkeypatch.setattr(modulo, "comprobarActualizacion", lambda forzar=False: llamadas.append(forzar) or {})

    cliente.get("/api/ajustes/version")
    cliente.get("/api/ajustes/version?forzar=1")

    assert llamadas == [False, True]


def test_cadaCategoriaTieneSuImagenEnLaPortada(cliente):
    from catalogo import CATEGORIAS

    html = cliente.get("/").get_data(as_text=True)

    assert html.count('class="iconoCategoria"') == len(CATEGORIAS)
    for categoria in CATEGORIAS:
        respuesta = cliente.get(f"/static/{categoria['imagen']}")
        assert respuesta.status_code == 200, categoria["slug"]
        assert respuesta.mimetype == "image/svg+xml"
        respuesta.close()
