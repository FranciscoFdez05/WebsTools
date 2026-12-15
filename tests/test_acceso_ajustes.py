"""Acceso a Ajustes con cookie: login, primera contrasena con codigo del log y cambio."""

import os

import pytest

import acceso_ajustes
from app import app, limiter
from config import Config

REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
LOCAL = {"REMOTE_ADDR": "127.0.0.1"}


@pytest.fixture
def cliente():
    """Cliente de pruebas con el limitador reiniciado."""
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def conPassword(monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta-de-env")


@pytest.fixture
def sinPassword(monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "")


def _entrar(cliente, password: str, siguiente: str = "/ajustes"):
    return cliente.post("/ajustes/acceso", data={"password": password, "siguiente": siguiente}, environ_base=REMOTO)


# --- login con cookie -----------------------------------------------------------------------

def test_loginCorrectoDejaCookiePersistente(cliente, conPassword):
    respuesta = _entrar(cliente, "secreta-de-env")

    assert respuesta.status_code == 302
    assert respuesta.headers["Location"].endswith("/ajustes")
    cookie = respuesta.headers["Set-Cookie"]
    # Expires: sobrevive a cerrar el navegador; HttpOnly: el JS de la pagina no la lee
    assert "Expires=" in cookie and "HttpOnly" in cookie and "SameSite=Lax" in cookie
    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 200


def test_loginIncorrectoNoEntra(cliente, conPassword):
    respuesta = _entrar(cliente, "mala")

    assert respuesta.status_code == 401
    assert "Contrasena incorrecta" in respuesta.get_data(as_text=True)
    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 302


def test_apiSinSesionDevuelve401JsonSinDialogo(cliente, conPassword):
    respuesta = cliente.post("/api/ajustes/actualizar-herramientas", environ_base=REMOTO)

    assert respuesta.status_code == 401
    assert respuesta.is_json
    assert "WWW-Authenticate" not in respuesta.headers


def test_cerrarSesionQuitaElAcceso(cliente, conPassword):
    _entrar(cliente, "secreta-de-env")

    cliente.post("/ajustes/salir", environ_base=REMOTO)

    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 302


def test_conSesionYaIniciadaElAccesoRedirige(cliente, conPassword):
    _entrar(cliente, "secreta-de-env")
    assert cliente.get("/ajustes/acceso", environ_base=REMOTO).status_code == 302


@pytest.mark.parametrize("destino", ["https://otra.web/", "//otra.web/", "/\\otra.web"])
def test_siguienteNoRedirigeFuera(cliente, conPassword, destino):
    respuesta = _entrar(cliente, "secreta-de-env", destino)
    assert respuesta.headers["Location"].endswith("/ajustes")


def test_loginDesdeOtraWebRechazado(cliente, conPassword):
    respuesta = cliente.post(
        "/ajustes/acceso", data={"password": "secreta-de-env"}, environ_base=REMOTO,
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert respuesta.status_code == 403


def test_basicSigueValiendoParaScripts(cliente, conPassword):
    import base64

    credenciales = base64.b64encode(b"x:secreta-de-env").decode()
    respuesta = cliente.get("/ajustes", environ_base=REMOTO, headers={"Authorization": f"Basic {credenciales}"})
    assert respuesta.status_code == 200


def test_cookieForjadaConOtraHuellaNoVale(cliente, conPassword):
    with cliente.session_transaction() as sesion:
        sesion[acceso_ajustes.CLAVE_SESION] = "0" * 64
    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 302


# --- primera contrasena desde la red --------------------------------------------------------

def test_sinPasswordLaPaginaPideElCodigo(cliente, sinPassword):
    respuesta = cliente.get("/ajustes/acceso", environ_base=REMOTO)

    assert respuesta.status_code == 200
    assert "Codigo del log" in respuesta.get_data(as_text=True)
    assert acceso_ajustes._codigoConfiguracion


def test_crearPasswordConCodigoCorrecto(cliente, sinPassword):
    codigo = acceso_ajustes.codigoConfiguracion()

    respuesta = cliente.post(
        "/ajustes/acceso", environ_base=REMOTO,
        data={"codigo": codigo, "password": "nueva-larga", "repetida": "nueva-larga"},
    )

    assert respuesta.status_code == 302
    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 200
    assert acceso_ajustes.passwordCorrecta("nueva-larga")
    # el codigo era de un solo uso
    assert acceso_ajustes._codigoConfiguracion is None


def test_crearPasswordConCodigoMaloNoCrea(cliente, sinPassword):
    acceso_ajustes.codigoConfiguracion()

    respuesta = cliente.post(
        "/ajustes/acceso", environ_base=REMOTO,
        data={"codigo": "inventado", "password": "nueva-larga", "repetida": "nueva-larga"},
    )

    assert respuesta.status_code == 401
    assert not acceso_ajustes.hayPassword()


@pytest.mark.parametrize("nueva, repetida", [("corta", "corta"), ("nueva-larga", "otra-larga"), ("x" * 300, "x" * 300)])
def test_crearPasswordInvalidaNoCrea(sinPassword, nueva, repetida):
    codigo = acceso_ajustes.codigoConfiguracion()
    with pytest.raises(acceso_ajustes.ErrorPassword):
        acceso_ajustes.crearPasswordInicial(codigo, nueva, repetida)
    assert not acceso_ajustes.hayPassword()


def test_conPasswordNoSePuedeUsarElCodigo(conPassword):
    with pytest.raises(acceso_ajustes.ErrorPassword):
        acceso_ajustes.crearPasswordInicial("lo-que-sea", "nueva-larga", "nueva-larga")


# --- cambiar la contrasena desde Ajustes ----------------------------------------------------

def _cambiar(cliente, actual, nueva, repetida=None, entorno=REMOTO):
    return cliente.post(
        "/api/ajustes/password", environ_base=entorno,
        json={"actual": actual, "nueva": nueva, "repetida": repetida if repetida is not None else nueva},
    )


def test_cambiarPasswordInvalidaOtrasSesiones(cliente, conPassword):
    otroNavegador = app.test_client()
    _entrar(cliente, "secreta-de-env")
    _entrar(otroNavegador, "secreta-de-env")

    respuesta = _cambiar(cliente, "secreta-de-env", "otra-mas-larga")

    assert respuesta.status_code == 200
    assert cliente.get("/ajustes", environ_base=REMOTO).status_code == 200
    assert otroNavegador.get("/ajustes", environ_base=REMOTO).status_code == 302
    # la de la web gana a la de .env
    assert acceso_ajustes.passwordCorrecta("otra-mas-larga")
    assert not acceso_ajustes.passwordCorrecta("secreta-de-env")


def test_cambiarPasswordConActualMalaFalla(cliente, conPassword):
    _entrar(cliente, "secreta-de-env")
    respuesta = _cambiar(cliente, "mala", "otra-mas-larga")
    assert respuesta.status_code == 400
    assert acceso_ajustes.passwordCorrecta("secreta-de-env")


def test_cambiarPasswordSinSesionPide401(cliente, conPassword):
    assert _cambiar(cliente, "secreta-de-env", "otra-mas-larga").status_code == 401


def test_cambiarPasswordConCamposQueNoSonTexto(cliente, conPassword):
    _entrar(cliente, "secreta-de-env")
    respuesta = cliente.post("/api/ajustes/password", environ_base=REMOTO, json={"actual": 1, "nueva": [], "repetida": None})
    assert respuesta.status_code == 400


def test_desdeElServidorSeCreaSinActual(cliente, sinPassword):
    respuesta = _cambiar(cliente, "", "primera-larga", entorno=LOCAL)

    assert respuesta.status_code == 200
    assert acceso_ajustes.passwordCorrecta("primera-larga")
    # la respuesta deja la sesion iniciada: recargar la pagina no pide la contrasena
    assert cliente.get("/ajustes", environ_base=LOCAL).status_code == 200


# --- almacen --------------------------------------------------------------------------------

def test_almacenGuardaSoloElHash(tmp_path):
    almacen = acceso_ajustes.AlmacenPassword(tmp_path / "a" / "password.json")

    almacen.guardarHash("scrypt:hash-de-prueba")

    assert almacen.leerHash() == "scrypt:hash-de-prueba"
    if os.name == "posix":
        assert (almacen.ruta.stat().st_mode & 0o777) == 0o600


def test_almacenRotoSeIgnora(tmp_path):
    ruta = tmp_path / "password.json"
    ruta.write_text("no es json", encoding="utf-8")
    assert acceso_ajustes.AlmacenPassword(ruta).leerHash() == ""


def test_passwordNoAsciiDeEnvSeCompara(monkeypatch):
    # compare_digest con str falla con caracteres no ASCII
    monkeypatch.setattr(Config, "ajustesPassword", "contraseña")
    assert acceso_ajustes.passwordCorrecta("contraseña")
    assert not acceso_ajustes.passwordCorrecta("contrasena")


def test_instaladorNoGeneraOtraSiHayPasswordDeLaWeb(tmp_path):
    import importlib.util
    from pathlib import Path

    rutaScript = Path(__file__).resolve().parent.parent / "tools" / "password_ajustes.py"
    especificacion = importlib.util.spec_from_file_location("password_ajustes", rutaScript)
    modulo = importlib.util.module_from_spec(especificacion)
    especificacion.loader.exec_module(modulo)
    (tmp_path / ".env").write_text("AJUSTES_PASSWORD=\n", encoding="utf-8")
    (tmp_path / "data" / "ajustes").mkdir(parents=True)
    (tmp_path / "data" / "ajustes" / "password.json").write_text('{"hash": "x"}', encoding="utf-8")

    assert modulo.asegurarPassword(tmp_path) == ""
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "AJUSTES_PASSWORD=\n"


# --- sesionAjustes en la consulta de version (boton de la ventana de actualizar) -----------


@pytest.fixture
def versionFalsa(monkeypatch):
    # sin esto la consulta saldria a GitHub
    import app as modulo

    monkeypatch.setattr(modulo, "comprobarActualizacion", lambda forzar=False: {"versionInstalada": "1.0.0"})


def test_versionSinSesionNoPermiteActualizar(cliente, conPassword, versionFalsa):
    respuesta = cliente.get("/api/ajustes/version", environ_base=REMOTO)

    assert respuesta.status_code == 200
    assert respuesta.get_json()["sesionAjustes"] is False


def test_versionConSesionPermiteActualizar(cliente, conPassword, versionFalsa):
    _entrar(cliente, "secreta-de-env")

    assert cliente.get("/api/ajustes/version", environ_base=REMOTO).get_json()["sesionAjustes"] is True


def test_versionSinPasswordCreadaSoloPermiteLocal(cliente, sinPassword, versionFalsa):
    assert cliente.get("/api/ajustes/version", environ_base=LOCAL).get_json()["sesionAjustes"] is True
    assert cliente.get("/api/ajustes/version", environ_base=REMOTO).get_json()["sesionAjustes"] is False


@pytest.mark.parametrize("destino", ["/\t/otro.example", "/\r/otro.example", "/\n/otro.example", "\t//otro.example"])
def test_siguienteConCaracteresDeControlNoRedirigeFuera(cliente, conPassword, destino):
    # al componer Location se quitan los tabuladores: "/\t/host" acababa siendo "//host"
    respuesta = _entrar(cliente, "secreta-de-env", destino)

    assert respuesta.status_code == 302
    assert respuesta.headers["Location"] == "/ajustes"
