"""Tests de los usuarios con certificado de cliente (clientes_tls.py) y su integracion en tls.py.

Caddy no se levanta: se reutiliza el CaddyFalso de test_tls, que guarda los Caddyfile cargados.
La CA de usuarios y clientes.json viven en un directorio temporal (fixture de conftest).
"""

import base64
import ssl
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

import clientes_tls
import tls
from config import Config
from tests.test_tls import cliente, entorno  # noqa: F401  (fixtures reutilizadas)


@pytest.fixture
def gestor():
    return clientes_tls.gestor()


@pytest.fixture
def httpsActivo(entorno):  # noqa: F811
    tls.emitirCertificado(["192.168.1.50"])
    tls.cambiarHttps(True, ["192.168.1.50"], "192.168.1.50")
    entorno.cargados.clear()
    return entorno


def _abrirP12(creado: dict):
    return pkcs12.load_key_and_certificates(creado["p12"], creado["password"].encode())


# --- Nombres -------------------------------------------------------------------------------

def test_validarNombreLimpiaEspacios():
    assert clientes_tls.validarNombre("  Movil   de Ana ") == "Movil de Ana"


@pytest.mark.parametrize("malo", ["", "   ", None, "a" * 65, 'con"comillas', "llave{", "barra/"])
def test_validarNombreRechazaLoQueNoVale(malo):
    with pytest.raises(clientes_tls.ErrorClientes):
        clientes_tls.validarNombre(malo)


def test_validarNombreConvierteSaltosDeLineaEnEspacios():
    assert clientes_tls.validarNombre("linea\nnueva") == "linea nueva"


def test_validarNombreAceptaAcentosYSignos():
    assert clientes_tls.validarNombre("Portatil de Begoña_2 @casa.lan") == "Portatil de Begoña_2 @casa.lan"


# --- Alta ------------------------------------------------------------------------------------

def test_crearDevuelveUnP12QueSeAbreConSuPassword(gestor):
    creado = gestor.crear("Movil de Ana")

    clave, certificado, cadena = _abrirP12(creado)
    assert clave is not None
    assert certificado.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "Movil de Ana"
    assert cadena[0].subject == gestor.autoridad.certificado().subject
    assert creado["fichero"] == "WebsTools-Movil-de-Ana.p12"
    assert creado["usuario"]["vigente"] is True


def test_crearConPasswordIncorrectaNoAbre(gestor):
    creado = gestor.crear("ana")

    with pytest.raises(ValueError):
        pkcs12.load_key_and_certificates(creado["p12"], b"otra")


def test_certificadoSoloSirveParaCliente(gestor):
    _, certificado, _ = _abrirP12(gestor.crear("ana"))

    usos = certificado.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert list(usos) == [ExtendedKeyUsageOID.CLIENT_AUTH]
    assert certificado.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False


def test_certificadoLoFirmaLaCaDeUsuarios(gestor):
    _, certificado, _ = _abrirP12(gestor.crear("ana"))

    certificado.verify_directly_issued_by(gestor.autoridad.certificado())


def test_noSeGuardaLaClavePrivadaDelUsuario(gestor):
    creado = gestor.crear("ana")

    contenido = (clientes_tls.CLIENTES_DIR / "clientes.json").read_text("utf-8")
    assert "PRIVATE KEY" not in contenido
    assert creado["password"] not in contenido


def test_laCaSeCreaUnaVezYSeReutiliza(gestor):
    gestor.crear("ana")
    primera = gestor.autoridad.rutaCertificado.read_bytes()
    gestor.crear("luis")

    assert gestor.autoridad.rutaCertificado.read_bytes() == primera


def test_nombreRepetidoEntreVigentesSeRechaza(gestor):
    gestor.crear("Ana")

    with pytest.raises(clientes_tls.ErrorClientes, match="Ya hay"):
        gestor.crear("ana")


def test_nombreDeUnRevocadoSePuedeReutilizar(gestor):
    usuario = gestor.crear("ana")["usuario"]
    gestor.revocar(usuario["id"])

    assert gestor.crear("ana")["usuario"]["vigente"] is True


def test_limiteDeUsuarios(gestor, monkeypatch):
    monkeypatch.setattr(clientes_tls, "MAX_USUARIOS", 1)
    gestor.crear("ana")

    with pytest.raises(clientes_tls.ErrorClientes, match="borra los revocados"):
        gestor.crear("luis")


def test_passwordEnGruposSinCaracteresAmbiguos():
    password = clientes_tls._generarPassword()

    grupos = password.split("-")
    assert len(grupos) == clientes_tls._GRUPOS_PASSWORD
    assert all(len(grupo) == clientes_tls._LONGITUD_GRUPO for grupo in grupos)
    assert not set(password) & set("0O1lI")


# --- Revocar, borrar, exigir ------------------------------------------------------------------

def test_revocarMarcaYConservaAlUsuario(gestor):
    usuario = gestor.crear("ana")["usuario"]

    gestor.revocar(usuario["id"])

    [guardado] = gestor.usuarios()
    assert guardado.revocado is not None
    assert gestor.vigentes() == []


def test_revocarUnoInexistente(gestor):
    with pytest.raises(clientes_tls.ErrorClienteNoEncontrado):
        gestor.revocar("abc")


def test_noSeRevocaAlUltimoVigenteSiSeExige(gestor):
    usuario = gestor.crear("ana")["usuario"]
    gestor.cambiarExigencia(True)

    with pytest.raises(clientes_tls.ErrorClientes, match="ultimo usuario"):
        gestor.revocar(usuario["id"])


def test_noSeExigeSinUsuariosVigentes(gestor):
    with pytest.raises(clientes_tls.ErrorClientes, match="al menos un usuario"):
        gestor.cambiarExigencia(True)


def test_borrarSoloRevocados(gestor):
    usuario = gestor.crear("ana")["usuario"]

    with pytest.raises(clientes_tls.ErrorClientes, match="Revoca"):
        gestor.borrar(usuario["id"])
    gestor.revocar(usuario["id"])
    gestor.borrar(usuario["id"])

    assert gestor.usuarios() == []


def test_caducadoNoCuentaComoVigente():
    ayer = (datetime.now(timezone.utc) - timedelta(days=1)).isoformat()
    usuario = clientes_tls.UsuarioCliente("1", "ana", "AA", "pem", ayer, ayer)

    assert usuario.vigente() is False
    assert usuario.resumen()["caducaPronto"] is False


def test_caducaProntoSeAvisa():
    ahora = datetime.now(timezone.utc)
    usuario = clientes_tls.UsuarioCliente("1", "ana", "AA", "pem", ahora.isoformat(), (ahora + timedelta(days=10)).isoformat())

    assert usuario.resumen(ahora)["caducaPronto"] is True


def test_jsonCorruptoNoExigeNada(gestor):
    clientes_tls.CLIENTES_DIR.mkdir(parents=True)
    (clientes_tls.CLIENTES_DIR / "clientes.json").write_text("{roto", "utf-8")

    assert gestor.exigido() is False
    assert gestor.usuarios() == []


def test_entradaMalFormadaSeIgnora(gestor):
    gestor.crear("ana")
    ruta = clientes_tls.CLIENTES_DIR / "clientes.json"
    ruta.write_text(ruta.read_text("utf-8").replace('"usuarios": [', '"usuarios": [{"raro": 1}, '), "utf-8")

    assert [usuario.nombre for usuario in gestor.usuarios()] == ["ana"]


# --- Bloque de Caddy ------------------------------------------------------------------------

def test_sinExigirNoHayBloque(gestor):
    gestor.crear("ana")

    assert gestor.bloqueClientAuth() is None


def test_bloqueLlevaLaCaYSoloLosVigentesMasElServicio(gestor):
    gestor.crear("ana")
    luis = gestor.crear("luis")["usuario"]
    gestor.cambiarExigencia(True)
    gestor.revocar(luis["id"])

    bloque = gestor.bloqueClientAuth()

    caDer = base64.b64encode(gestor.autoridad.certificado().public_bytes(serialization.Encoding.DER)).decode()
    assert "mode require_and_verify" in bloque
    assert f"trust_der {caDer}" in bloque
    assert bloque.count("-----BEGIN CERTIFICATE-----") == 2  # ana + servicio
    assert gestor.usuarios()[1].certificado.strip() not in bloque
    assert gestor.usuarios()[0].certificado.strip() in bloque
    # los PEM van entrecomillados y sin comillas dentro: no pueden romper el token
    assert bloque.count('"') == 4


def test_cargarCertificadoServicioSoloSiSeExige(gestor):
    gestor.crear("ana")
    contexto = ssl.create_default_context()
    gestor.cargarCertificadoServicio(contexto)  # sin exigir: no hace nada ni crea ficheros
    assert not gestor.autoridad.rutaServicioCertificado.exists()

    gestor.cambiarExigencia(True)
    gestor.bloqueClientAuth()
    gestor.cargarCertificadoServicio(contexto)


# --- Integracion con tls.py ------------------------------------------------------------------

def test_caddyfileActivoConCertificadoExigido(httpsActivo):
    gestor = clientes_tls.gestor()
    gestor.crear("ana")
    gestor.cambiarExigencia(True)

    caddyfile = tls.construirCaddyfile(True, ["192.168.1.50"])

    cifrado = caddyfile.split("http://:8580")[1]
    assert "\ttls internal {\n\t\tclient_auth {" in cifrado
    # el HTTP sigue en claro y sin pedir certificado: es el acceso de rescate
    claro = caddyfile.split("https://")[0]
    assert "client_auth" not in claro


def test_paginaDePruebaNoPideCertificado(entorno):  # noqa: F811
    gestor = clientes_tls.gestor()
    gestor.crear("ana")
    gestor.cambiarExigencia(True)

    assert "client_auth" not in tls.construirCaddyfile(False, ["192.168.1.50"], preparando=True)


def test_exigirRecargaCaddy(httpsActivo):
    clientes_tls.gestor().crear("ana")
    httpsActivo.cargados.clear()

    tls.exigirCertificadoCliente(True)

    assert "client_auth" in httpsActivo.cargados[-1]


def test_exigirSiCaddyRechazaVuelveAtras(httpsActivo):
    clientes_tls.gestor().crear("ana")
    httpsActivo.rechazarLoad = True

    with pytest.raises(tls.ErrorCaddy):
        tls.exigirCertificadoCliente(True)
    assert clientes_tls.gestor().almacen.leer()[0] is False


def test_exigirSinCaddyEsConflicto(entorno, monkeypatch):  # noqa: F811
    monkeypatch.setattr(Config, "caddyAdminUrl", "")

    with pytest.raises(tls.ErrorConflicto):
        tls.exigirCertificadoCliente(True)


def test_revocarQuitaElCertificadoDeCaddy(httpsActivo):
    gestor = clientes_tls.gestor()
    gestor.crear("ana")
    luis = gestor.crear("luis")["usuario"]
    tls.exigirCertificadoCliente(True)
    pemLuis = gestor.usuarios()[1].certificado.strip()
    assert pemLuis in httpsActivo.cargados[-1]

    tls.revocarUsuarioCliente(luis["id"])

    assert pemLuis not in httpsActivo.cargados[-1]


def test_crearConHttpsApagadoNoTocaCaddy(entorno):  # noqa: F811
    tls.crearUsuarioCliente("ana")

    assert entorno.cargados == []


def test_rescateDesdeLaLineaDeComandos(httpsActivo):
    clientes_tls.gestor().crear("ana")
    tls.exigirCertificadoCliente(True)

    assert clientes_tls.main(["desactivar"]) == 0

    assert clientes_tls.gestor().exigido() is False
    assert "client_auth" not in httpsActivo.cargados[-1]


def test_convergerMantieneElCertificadoExigido(httpsActivo):
    clientes_tls.gestor().crear("ana")
    tls.exigirCertificadoCliente(True)
    httpsActivo.cargados.clear()

    tls.converger()

    assert "client_auth" in httpsActivo.cargados[-1]


# --- Rutas ---------------------------------------------------------------------------------

def test_rutaCrearDevuelveP12YPassword(cliente):  # noqa: F811
    respuesta = cliente.post("/api/tls/clientes", json={"nombre": "Movil de Ana"})

    assert respuesta.status_code == 200
    assert respuesta.headers["Cache-Control"] == "no-store"
    datos = respuesta.get_json()
    pkcs12.load_key_and_certificates(base64.b64decode(datos["p12"]), datos["password"].encode())
    assert datos["estado"]["clientes"]["vigentes"] == 1


def test_rutaCrearNombreInvalidoEs400(cliente):  # noqa: F811
    respuesta = cliente.post("/api/tls/clientes", json={"nombre": ""})

    assert respuesta.status_code == 400
    assert "nombre" in respuesta.get_json()["error"]


def test_rutaRevocarYBorrar(cliente):  # noqa: F811
    identificador = cliente.post("/api/tls/clientes", json={"nombre": "ana"}).get_json()["usuario"]["id"]

    revocado = cliente.post(f"/api/tls/clientes/{identificador}/revocar")
    assert revocado.get_json()["clientes"]["usuarios"][0]["revocado"]
    borrado = cliente.post(f"/api/tls/clientes/{identificador}/borrar")
    assert borrado.get_json()["clientes"]["usuarios"] == []


def test_rutaRevocarInexistenteEs404(cliente):  # noqa: F811
    assert cliente.post("/api/tls/clientes/zzz/revocar").status_code == 404


def test_rutaExigirSinUsuariosEs400(cliente):  # noqa: F811
    assert cliente.post("/api/tls/clientes/exigir", json={"exigir": True}).status_code == 400


def test_rutasDeUsuariosPidenLaContrasenaDeAjustes(cliente, monkeypatch):  # noqa: F811
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")

    assert cliente.post("/api/tls/clientes", json={"nombre": "ana"}).status_code == 401
    assert cliente.post("/api/tls/clientes/exigir", json={"exigir": False}).status_code == 401


def test_estadoTlsIncluyeLosUsuarios(cliente):  # noqa: F811
    datos = cliente.get("/api/tls").get_json()

    assert datos["clientes"] == {"exigir": False, "exigido": False, "vigentes": 0, "usuarios": []}


# --- Concurrencia ----------------------------------------------------------------------------

def test_gestorComparteLosCerrojosEntrePeticiones():
    uno, otro = clientes_tls.gestor(), clientes_tls.gestor()

    assert uno.almacen.cerrojo is otro.almacen.cerrojo
    assert uno.autoridad._cerrojo is otro.autoridad._cerrojo


def test_altasSimultaneasNoSePisan():
    nombres = {f"usuario{indice}" for indice in range(8)}

    # un gestor por alta, como hace cada peticion
    with ThreadPoolExecutor(max_workers=len(nombres)) as ejecutor:
        list(ejecutor.map(lambda nombre: clientes_tls.gestor().crear(nombre), nombres))

    assert {usuario.nombre for usuario in clientes_tls.gestor().usuarios()} == nombres
