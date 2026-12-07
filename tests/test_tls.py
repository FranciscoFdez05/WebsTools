"""Tests del HTTPS gestionado con Caddy: logica de tls.py, rutas y tools/puertos.py.

Caddy no se levanta: la unica E/S hacia el proxy es tls._admin, que se sustituye por un
falso que apunta lo que se le carga y devuelve una CA de mentira.
"""

import importlib.util
import json
import urllib.error
from pathlib import Path

import pytest

import tls
from app import app, limiter
from config import Config

RAIZ = Path(__file__).resolve().parent.parent
CA_FALSA = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"


class CaddyFalso:
    """Sustituto de tls._admin: guarda los Caddyfile cargados y sirve /pki y /config."""

    def __init__(self, conCa=True, rechazarLoad=False, caido=False):
        self.conCa = conCa
        self.rechazarLoad = rechazarLoad
        self.caido = caido
        self.cargados = []

    def __call__(self, ruta, datos=None, tipo=None):
        if self.caido:
            raise ConnectionRefusedError("caddy caido")
        if ruta == "/load":
            if self.rechazarLoad:
                raise urllib.error.HTTPError(ruta, 400, "mal", {}, _Cuerpo(b"Caddyfile invalido"))
            self.cargados.append(datos.decode("utf-8"))
            return b""
        if ruta.startswith("/pki/ca/"):
            if not self.conCa:
                raise urllib.error.HTTPError(ruta, 404, "no", {}, _Cuerpo(b""))
            return json.dumps({"root_certificate": CA_FALSA}).encode()
        if ruta == "/config/":
            return (self.cargados[-1] if self.cargados else "").encode()
        raise AssertionError(f"ruta inesperada {ruta}")


class _Cuerpo:
    def __init__(self, datos):
        self.datos = datos

    def read(self, *_):
        return self.datos

    def close(self):
        pass


@pytest.fixture
def entorno(tmp_path, monkeypatch):
    """Estado en un directorio temporal y Caddy falso, con puertos y Caddy configurados."""
    monkeypatch.setattr(tls, "TLS_DIR", tmp_path / "tls")
    monkeypatch.setattr(tls, "ESTADO_FILE", tmp_path / "tls" / "estado.json")
    monkeypatch.setattr(tls, "_ESPERA_CA", 0)
    monkeypatch.setattr(tls, "_ESPERA_REINTENTO", 0)
    monkeypatch.setattr(Config, "caddyAdminUrl", "http://caddy:2019")
    monkeypatch.setattr(Config, "port", 8580)
    monkeypatch.setattr(Config, "puertoHttps", 8543)
    monkeypatch.setattr(Config, "lanIp", "192.168.1.50")
    caddy = CaddyFalso()
    monkeypatch.setattr(tls, "_admin", caddy)
    return caddy


@pytest.fixture
def cliente(entorno):
    with app.app_context():
        limiter.reset()
    return app.test_client()


# --- nombres -------------------------------------------------------------------------------

def test_normalizarNombresLimpiaUrlsPuertosYDuplicados():
    nombres = ["https://192.168.1.50:8543/ajustes", "WebsTools.LAN.", "webstools.lan", "[::1]:8543"]

    assert tls.normalizarNombres(nombres) == ["192.168.1.50", "webstools.lan"]


def test_normalizarNombresConservaIpv6SinPuerto():
    assert tls.normalizarNombres(["fe80::1"]) == ["fe80::1"]


@pytest.mark.parametrize("malicioso", ["a b", "evil}\nadmin", "x#y", "", "  ", "a\"b", "*.*.lan"])
def test_normalizarNombresDescartaLoQueRomperiaElCaddyfile(malicioso):
    assert tls.normalizarNombres([malicioso]) == []


def test_normalizarNombresAceptaComodinYNone():
    assert tls.normalizarNombres(["*.casa.lan"]) == ["*.casa.lan"]
    assert tls.normalizarNombres(None) == []


def test_cubreCuentaConLocalhostSiempre():
    assert tls.cubre(["192.168.1.50"], "localhost")
    assert tls.cubre(["192.168.1.50"], "192.168.1.50")
    assert not tls.cubre(["192.168.1.50"], "webstools.lan")
    assert tls.cubre(["192.168.1.50"], "")


def test_nombrePorDefectoPrefiereLaIpDeLaLan(entorno):
    assert tls.nombrePorDefecto(["webstools.lan", "10.0.0.2", "192.168.1.50"]) == "192.168.1.50"
    assert tls.nombrePorDefecto(["webstools.lan", "10.0.0.2"]) == "10.0.0.2"
    assert tls.nombrePorDefecto(["webstools.lan"]) == "webstools.lan"
    assert tls.nombrePorDefecto([]) is None


def test_nombresSugeridosJuntaHostEIpLan(entorno):
    assert tls.nombresSugeridos("servidor.lan") == ["servidor.lan", "192.168.1.50"]


# --- Caddyfile -----------------------------------------------------------------------------

def test_caddyfileSinNombresSirveSoloEnClaro(entorno):
    caddyfile = tls.construirCaddyfile(True, [])

    assert "auto_https off" in caddyfile
    assert ":8580 {" in caddyfile
    assert "tls internal" not in caddyfile
    assert "8543" not in caddyfile


def test_caddyfilePreparandoMontaPaginaDePruebaSinTocarElHttp(entorno):
    caddyfile = tls.construirCaddyfile(False, ["192.168.1.50"], preparando=True)

    assert "http://:8580 {" in caddyfile
    assert "https://192.168.1.50:8543, https://localhost:8543, https://127.0.0.1:8543 {" in caddyfile
    assert "respond" in caddyfile
    assert "reverse_proxy webtools:8580" in caddyfile
    # la pagina de prueba no puede ser una segunda entrada a la aplicacion
    bloquePrueba = caddyfile.split("https://192.168.1.50:8543")[1]
    assert "reverse_proxy" not in bloquePrueba
    assert "default_sni 192.168.1.50" in caddyfile


def test_caddyfileActivoSirveLaAppPorHttpsYMantieneElHttp(entorno):
    caddyfile = tls.construirCaddyfile(True, ["192.168.1.50"])

    assert "http://:8580 {" in caddyfile
    bloqueHttps = caddyfile.split("https://192.168.1.50:8543")[1]
    assert "tls internal" in bloqueHttps
    assert "reverse_proxy webtools:8580" in bloqueHttps
    assert "respond" not in caddyfile
    assert "admin :2019" in caddyfile


def test_paginaDePruebaNoRompeElTokenDelCaddyfile():
    assert '"' not in tls._PAGINA_PRUEBA
    assert "{" not in tls._PAGINA_PRUEBA and "}" not in tls._PAGINA_PRUEBA


# --- estado y puertos ----------------------------------------------------------------------

def test_leerEstadoSinFicheroDevuelveDefecto(entorno):
    assert tls.leerEstado()["activado"] is False
    assert tls.puertoHttpPedido() == 8580
    assert tls.puertoHttpsPedido() == 8543
    assert not tls.puertosPendientes()


def test_leerEstadoCorruptoNoLanza(entorno):
    tls.TLS_DIR.mkdir(parents=True)
    tls.ESTADO_FILE.write_text("{no es json", encoding="utf-8")

    assert tls.leerEstado()["activado"] is False


def test_leerEstadoIgnoraPuertosFueraDeRango(entorno):
    tls.TLS_DIR.mkdir(parents=True)
    tls.ESTADO_FILE.write_text(json.dumps({"puertoHttp": 80, "puertoHttps": True}), encoding="utf-8")

    estado = tls.leerEstado()
    assert estado["puertoHttp"] is None
    assert estado["puertoHttps"] is None


def test_elegirPuertosQuedaPendienteHastaRecrear(entorno):
    tls.elegirPuertos(9080, 9443)

    assert tls.puertoHttpPedido() == 9080
    assert tls.puertoHttpsPedido() == 9443
    assert tls.puertosPendientes()


@pytest.mark.parametrize("http,https", [(80, 8543), (8580, 70000), ("x", 8543), (8580, 8580), (None, None)])
def test_elegirPuertosRechazaValoresInvalidos(entorno, http, https):
    with pytest.raises(tls.ErrorValidacion):
        tls.elegirPuertos(http, https)


def test_elegirPuertosNoCambiaElHttpsConElHttpsActivo(entorno):
    tls.guardarEstado(True, ["192.168.1.50"])

    with pytest.raises(tls.ErrorConflicto):
        tls.elegirPuertos(8580, 9443)
    # el HTTP si se puede cambiar: es el acceso de rescate
    tls.elegirPuertos(9080, 8543)
    assert tls.puertoHttpPedido() == 9080


def test_guardarEstadoConservaLosPuertos(entorno):
    tls.elegirPuertos(9080, 9443)
    tls.guardarEstado(False, ["192.168.1.50"])

    assert tls.leerEstado()["puertoHttps"] == 9443


# --- operaciones ---------------------------------------------------------------------------

def test_emitirCertificadoCargaPaginaDePruebaYNoActiva(entorno):
    nombres = tls.emitirCertificado(["192.168.1.50"])

    assert nombres == ["192.168.1.50"]
    assert "respond" in entorno.cargados[-1]
    assert tls.leerEstado()["nombres"] == ["192.168.1.50"]
    assert not tls.httpsActivo()


def test_emitirCertificadoSinCaddyEsConflicto(entorno, monkeypatch):
    monkeypatch.setattr(Config, "caddyAdminUrl", "")

    with pytest.raises(tls.ErrorConflicto):
        tls.emitirCertificado(["192.168.1.50"])


def test_emitirCertificadoSinNombresValidosEsError(entorno):
    with pytest.raises(tls.ErrorValidacion):
        tls.emitirCertificado(["a b"])


def test_emitirCertificadoSiCaddyNoEmiteNoGuardaNada(entorno):
    entorno.conCa = False

    with pytest.raises(tls.ErrorCaddy):
        tls.emitirCertificado(["192.168.1.50"])
    assert tls.leerEstado()["nombres"] == []


def test_activarRechazaUnaListaQueNoCubreLaDireccionActual(entorno):
    with pytest.raises(tls.ErrorValidacion):
        tls.cambiarHttps(True, ["192.168.1.50"], "webstools.lan")
    assert entorno.cargados == []


def test_activarYDesactivar(entorno):
    tls.cambiarHttps(True, ["192.168.1.50"], "192.168.1.50")
    assert tls.httpsActivo()
    assert "tls internal" in entorno.cargados[-1]

    tls.cambiarHttps(False, None, "192.168.1.50")
    assert not tls.httpsActivo()
    # los nombres se conservan para volver a activar sin reemitir
    assert tls.leerEstado()["nombres"] == ["192.168.1.50"]
    assert "tls internal" not in entorno.cargados[-1]


def test_activoNoPermiteCambiarLosNombres(entorno):
    tls.cambiarHttps(True, ["192.168.1.50"], "192.168.1.50")

    with pytest.raises(tls.ErrorConflicto):
        tls.cambiarHttps(True, ["192.168.1.50", "webstools.lan"], "192.168.1.50")


def test_siCaddyRechazaNoSeGuardaElEstado(entorno):
    entorno.rechazarLoad = True

    with pytest.raises(tls.ErrorCaddy, match="Caddyfile invalido"):
        tls.cambiarHttps(True, ["192.168.1.50"], "192.168.1.50")
    assert not tls.httpsActivo()


def test_levantarComprobacionReaplicaLaPaginaDePrueba(entorno):
    tls.guardarEstado(False, ["192.168.1.50"])

    assert tls.levantarComprobacion() == 8543
    assert "respond" in entorno.cargados[-1]


def test_levantarComprobacionSinCertificadoEsConflicto(entorno):
    with pytest.raises(tls.ErrorConflicto):
        tls.levantarComprobacion()


def test_probarConProxyCaidoNoLanza(entorno):
    entorno.caido = True

    resultado = tls.probar()
    assert resultado["proxy"] is False
    assert resultado["error"]


def test_probarSinNombresLoDice(entorno):
    resultado = tls.probar()

    assert resultado["proxy"] is True
    assert "certificado" in resultado["error"]


def test_resumenCertificadoCalculaDias():
    cert = {"subjectAltName": (("DNS", "localhost"), ("IP Address", "192.168.1.50")),
            "notAfter": "Jan  1 00:00:00 2100 GMT"}

    resumen = tls._resumenCertificado(cert)
    assert resumen["cubre"] == ["localhost", "192.168.1.50"]
    assert resumen["caduca"] == "2100-01-01"
    assert resumen["dias"] > 0


def test_convergerReaplicaElEstadoGuardado(entorno):
    tls.guardarEstado(True, ["192.168.1.50"])

    tls.converger()
    assert "tls internal" in entorno.cargados[-1]


def test_convergerConProxyCaidoNoLanza(entorno):
    entorno.caido = True

    tls.converger()


def test_convergerSinCaddyNoHaceNada(entorno, monkeypatch):
    monkeypatch.setattr(Config, "caddyAdminUrl", "")

    tls.converger()
    assert tls.convergerEnSegundoPlano() is None
    assert entorno.cargados == []


# --- rutas ---------------------------------------------------------------------------------

def test_rutaEstadoDevuelveLoQuePintaElPanel(cliente):
    respuesta = cliente.get("/api/tls", headers={"Host": "192.168.1.50:8580"})
    cuerpo = respuesta.get_json()

    assert respuesta.status_code == 200
    assert cuerpo["gestionado"] and cuerpo["proxyDisponible"]
    assert cuerpo["nombreActual"] == "192.168.1.50"
    assert cuerpo["puertoHttp"] == 8580 and cuerpo["puertoHttps"] == 8543


def test_rutaPrepararYActivar(cliente, entorno):
    cabeceras = {"Host": "192.168.1.50:8580"}
    respuesta = cliente.post("/api/tls/preparar", json={"nombres": ["192.168.1.50"]}, headers=cabeceras)
    assert respuesta.status_code == 200
    assert respuesta.get_json()["caDisponible"]

    respuesta = cliente.post("/api/tls", json={"activado": True, "nombres": ["192.168.1.50"]}, headers=cabeceras)
    assert respuesta.status_code == 200
    assert respuesta.get_json()["activado"]


def test_rutaErroresDelDominioLleganComoJson(cliente):
    respuesta = cliente.post("/api/tls/preparar", json={"nombres": []})

    assert respuesta.status_code == 400
    assert respuesta.get_json()["codigo"] == 400


def test_rutaCuerpoQueNoEsObjetoNoRompe(cliente):
    respuesta = cliente.post("/api/tls/puertos", json=[1, 2])

    assert respuesta.status_code == 400


def test_rutaProxyCaidoEs502(cliente, entorno):
    entorno.caido = True
    respuesta = cliente.post("/api/tls/preparar", json={"nombres": ["192.168.1.50"]})

    assert respuesta.status_code == 502


def test_rutaDescargaCa(cliente):
    respuesta = cliente.get("/api/tls/ca.crt")

    assert respuesta.status_code == 200
    assert respuesta.headers["Content-Type"] == "application/x-x509-ca-cert"
    assert "WebsTools-CA.crt" in respuesta.headers["Content-Disposition"]
    assert respuesta.get_data(as_text=True) == CA_FALSA


def test_rutasTlsPidenLaContrasenaDeAjustes(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")

    assert cliente.get("/api/tls").status_code == 401
    assert cliente.get("/api/tls/ca.crt").status_code == 401
    assert cliente.get("/api/tls", auth=("", "secreta")).status_code == 200


def test_ajustesIncluyeLaSeccionHttps(cliente):
    html = cliente.get("/ajustes").get_data(as_text=True)

    assert 'id="seccionHttps"' in html
    assert "js/https.js" in html


# --- tools/puertos.py ----------------------------------------------------------------------

def _cargarPuertos():
    especificacion = importlib.util.spec_from_file_location("puertos", RAIZ / "tools" / "puertos.py")
    modulo = importlib.util.module_from_spec(especificacion)
    especificacion.loader.exec_module(modulo)
    return modulo


def test_puertosPorDefectoSinConfig(tmp_path):
    assert _cargarPuertos().resolverPuertos(tmp_path) == (8580, 8543)


def test_puertosDeConfigIni(tmp_path):
    (tmp_path / "config.ini").write_text("[server]\nport = 9000\n[https]\npuerto = 9443\n", encoding="utf-8")

    assert _cargarPuertos().resolverPuertos(tmp_path) == (9000, 9443)


def test_puertosDeAjustesGananAConfigIni(tmp_path):
    (tmp_path / "config.ini").write_text("[server]\nport = 9000\n", encoding="utf-8")
    (tmp_path / "data" / "tls").mkdir(parents=True)
    (tmp_path / "data" / "tls" / "estado.json").write_text(
        json.dumps({"puertoHttp": 7080, "puertoHttps": 7443}), encoding="utf-8"
    )

    assert _cargarPuertos().resolverPuertos(tmp_path) == (7080, 7443)


def test_puertosIgualesSeSeparan(tmp_path):
    (tmp_path / "config.ini").write_text("[server]\nport = 8543\n", encoding="utf-8")

    http, https = _cargarPuertos().resolverPuertos(tmp_path)
    assert http == 8543 and https != http


def test_puertosConEstadoCorruptoCaenAConfig(tmp_path):
    (tmp_path / "data" / "tls").mkdir(parents=True)
    (tmp_path / "data" / "tls" / "estado.json").write_text("roto", encoding="utf-8")

    assert _cargarPuertos().resolverPuertos(tmp_path) == (8580, 8543)


def test_configIniDelRepoTraeLosPuertosPorDefecto():
    assert _cargarPuertos().resolverPuertos(RAIZ.parent / "no-existe") == (8580, 8543)
    puertos = _cargarPuertos()
    import configparser

    config = configparser.ConfigParser()
    config.read(RAIZ / "config.ini")
    assert puertos.puertoValido(config.get("server", "port")) == 8580
    assert puertos.puertoValido(config.get("https", "puerto")) == 8543
