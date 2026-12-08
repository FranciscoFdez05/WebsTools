"""Tests de regresion de los hallazgos de las auditorias de seguridad, robustez y rendimiento.

Cada test lleva en su nombre o docstring el ID del hallazgo (SEC-xx, BUG-xx, PERF-xx) que
cubre, para poder rastrear por que existe el limite que comprueba.
"""
import ipaddress
import os
import sqlite3
import tempfile
import time

import httpx
import pytest

from app import app, limiter
from categories.archivos import logic as logicArchivos
from categories.json_prog import logic as logicJson
from categories.osint import logic as logicOsint
from categories.osint import recon
from categories.texto import logic as logicTexto
from categories.utilidades import logic as logicUtilidades


@pytest.fixture
def cliente():
    """Cliente de pruebas con el limitador reiniciado."""
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _bytesBaseDatos(sentencias: list[str]) -> bytes:
    """Crea una base de datos SQLite temporal con las sentencias dadas y devuelve sus bytes.

    Args:
        sentencias: SQL a ejecutar en orden.

    Returns:
        Contenido binario del archivo .db.
    """
    descriptor, ruta = tempfile.mkstemp(suffix=".db")
    os.close(descriptor)
    try:
        with sqlite3.connect(ruta) as conexion:
            for sentencia in sentencias:
                conexion.execute(sentencia)
        conexion.close()
        with open(ruta, "rb") as archivo:
            return archivo.read()
    finally:
        os.unlink(ruta)


# --- SEC-01: pseudo-etiquetas de exiftool ---------------------------------------------------

@pytest.mark.parametrize("etiqueta", [
    "FileName", "filename", "Directory", "HardLink", "SymLink", "TestName", "Geotag",
    "System:FileName", "File:Comment", "FileModifyDate", "FilePermissions", "FileName-en", "MDItemComment",
])
def test_sec01_etiquetasDeSistemaRechazadas(etiqueta):
    with pytest.raises(ValueError, match="no es un metadato editable"):
        logicArchivos._argumentosEtiquetas({etiqueta: "/usr/local/lib/python3.11/site-packages/x.pth"})


@pytest.mark.parametrize("etiqueta", ["Artist", "Copyright", "EXIF:Artist", "XMP-dc:Title", "Title-es", "UserComment"])
def test_sec01_etiquetasNormalesPermitidas(etiqueta):
    assert logicArchivos._argumentosEtiquetas({etiqueta: "valor"}) == [f"-{etiqueta}=valor"]


# --- SEC-02: SSRF en el probador de API -----------------------------------------------------

@pytest.mark.parametrize("url", ["http://127.0.0.1:2019/config/", "http://169.254.169.254/latest/meta-data/", "http://192.168.1.1/"])
def test_sec02_probadorApiRechazaRedInterna(monkeypatch, url):
    monkeypatch.setattr(logicUtilidades.Config, "osintPermitirRedesInternas", False)
    with pytest.raises(ValueError, match="no permitida"):
        logicUtilidades.probarApi(url, "clave123", None, "authorization-bearer", "GET")


def test_sec02_transporteNoValidaConRedesInternasActivadas(monkeypatch):
    monkeypatch.setattr(logicUtilidades.Config, "osintPermitirRedesInternas", True)
    llamadas = []
    monkeypatch.setattr(logicUtilidades, "_resolverIpSegura", lambda host: llamadas.append(host))
    # la opcion de config.ini desactiva el filtro a proposito: ni resuelve ni fija la IP
    with pytest.raises(httpx.HTTPError):
        logicUtilidades.TransporteIpValidada().handle_request(httpx.Request("GET", "http://127.0.0.1:9/"))
    assert llamadas == []


def test_sec05_transporteConectaALaIpValidadaConElNombreOriginal(monkeypatch):
    monkeypatch.setattr(logicUtilidades.Config, "osintPermitirRedesInternas", False)
    monkeypatch.setattr(logicUtilidades, "_resolverIpSegura", lambda host: ipaddress.ip_address("93.184.216.34"))
    enviadas = []
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", lambda self, peticion: enviadas.append(peticion) or httpx.Response(200))
    logicUtilidades.TransporteIpValidada().handle_request(httpx.Request("GET", "https://ejemplo.com/ruta?a=1"))
    assert str(enviadas[0].url) == "https://93.184.216.34/ruta?a=1"
    assert enviadas[0].headers["host"] == "ejemplo.com"
    assert enviadas[0].extensions["sni_hostname"] == "ejemplo.com"


def test_sec05_transporteRechazaRebindingAInterna(monkeypatch):
    monkeypatch.setattr(logicUtilidades.Config, "osintPermitirRedesInternas", False)
    monkeypatch.setattr(logicUtilidades.socket, "getaddrinfo", lambda *a, **k: [(2, 1, 6, "", ("10.0.0.5", 0))])
    with pytest.raises(ValueError, match="no permitida"):
        logicUtilidades.TransporteIpValidada().handle_request(httpx.Request("GET", "http://rebind.example.com/"))


# --- SEC-03 / PERF-02: ReDoS en la extraccion de emails -------------------------------------

def test_sec03_regexEmailsLinealConTiraLargaSinArroba():
    inicio = time.monotonic()
    recon.EXPRESION_EMAILS_EN_TEXTO.findall("a" * 3_000_000)
    assert time.monotonic() - inicio < 2


def test_sec03_regexEmailsSigueEncontrandoEmails():
    texto = "contacto: juan.perez@ejemplo.es, <b>info@sub.dominio.com</b> y mal@@x.com"
    assert set(recon.EXPRESION_EMAILS_EN_TEXTO.findall(texto)) == {"juan.perez@ejemplo.es", "info@sub.dominio.com"}


# --- SEC-04: vistas recursivas en el visor SQLite -------------------------------------------

def test_sec04_vistaRecursivaInfinitaNoBloquea():
    datos = _bytesBaseDatos([
        "CREATE TABLE t (x INTEGER)",
        "CREATE VIEW v AS WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) SELECT count(*) FROM c",
    ])
    inicio = time.monotonic()
    resumen = logicArchivos.explorarBaseDatos(datos)
    assert {objeto["nombre"]: objeto["filas"] for objeto in resumen["objetos"]} == {"t": 0, "v": None}

    with pytest.raises(ValueError, match="limite"):
        logicArchivos.explorarBaseDatos(datos, tabla="v")
    assert time.monotonic() - inicio < logicArchivos.SEGUNDOS_MAXIMOS_CONSULTA_BD + 5


def test_perf09_totalFilasDeTablaSinRecontar():
    datos = _bytesBaseDatos(["CREATE TABLE t (x INTEGER)", "INSERT INTO t VALUES (1)", "INSERT INTO t VALUES (2)"])
    assert logicArchivos.explorarBaseDatos(datos, tabla="t")["totalFilas"] == 2


# --- SEC-05: el escaner conecta a la IP validada --------------------------------------------

def test_sec05_escanerUsaLaIpValidada(monkeypatch):
    resueltos = []
    getaddrinfoReal = recon.socket.getaddrinfo

    def getaddrinfoEspia(host, *argumentos, **claves):
        resueltos.append(host)
        return getaddrinfoReal(host, *argumentos, **claves)

    monkeypatch.setattr(recon.socket, "getaddrinfo", getaddrinfoEspia)
    resultado = recon.escanearPuertos("rebinding.invalid", "9", ipValidada=ipaddress.ip_address("127.0.0.1"))
    assert resueltos == ["127.0.0.1"]
    assert resultado["ip"] == "127.0.0.1"


# --- SEC-12: CGNAT y direcciones no globales ------------------------------------------------

@pytest.mark.parametrize("direccion", ["100.64.0.1", "100.127.255.254", "::ffff:127.0.0.1"])
def test_sec12_direccionesNoGlobalesBloqueadas(direccion):
    assert logicUtilidades._esIpBloqueada(ipaddress.ip_address(direccion))


def test_sec12_ipPublicaNoBloqueada():
    assert not logicUtilidades._esIpBloqueada(ipaddress.ip_address("93.184.216.34"))


# --- BUG-01 / PERF-03 / PERF-04: coste de los embellecedores --------------------------------

@pytest.mark.parametrize("funcion, entrada", [
    (logicJson.beautifyHtml, "<div>" * 2000),
    (logicJson.beautifyJavascript, "[" * 2000),
    (logicJson.beautifyCss, "a{" * 2000),
    (logicJson.formatearJson, "[" * 2000 + "]" * 2000),
])
def test_bug01_anidamientoExcesivoRechazado(funcion, entrada):
    inicio = time.monotonic()
    with pytest.raises(ValueError, match="niveles de anidamiento"):
        funcion(entrada)
    assert time.monotonic() - inicio < 1


def test_bug01_tamanoExcesivoRechazado():
    with pytest.raises(ValueError, match="maximo"):
        logicJson.beautifyJavascript("a;" * (logicJson.MAX_CARACTERES_BEAUTIFY // 2 + 1))


def test_bug01_htmlConElementosVaciosNoCuentaComoAnidado():
    resultado = logicJson.beautifyHtml("<br>" * 5000 + "<img src=x>" * 10 + "<p>ok</p>")
    assert "ok" in resultado["resultado"]


def test_bug01_anidamientoNormalSeFormatea():
    assert "resultado" in logicJson.formatearJson("[" * 50 + "]" * 50)


# --- BUG-04 / BUG-05: entradas limite en archivos -------------------------------------------

def test_bug04_metadatosJsonMuyAnidado(monkeypatch):
    with pytest.raises(ValueError, match="anidado"):
        logicArchivos.editarMetadatosImagen(b"x", "[" * 100_000)


def test_bug05_longitudMinimaEnormeRechazada():
    with pytest.raises(ValueError, match="no puede superar"):
        logicArchivos.extraerStrings(b"abc", "9" * 30)


def test_perf07_extraerStringsCuentaSinMaterializarTodo():
    resultado = logicArchivos.extraerStrings(b"ab\x00" * 2000, 1)
    assert resultado["totalEncontradas"] == 2000
    assert len(resultado["cadenas"]) == logicArchivos.LONGITUD_MAXIMA_STRINGS
    assert resultado["truncado"] is True


# --- BUG-06 / BUG-10: lectura de la entrada -------------------------------------------------

def test_bug06_jsonRotoDevuelve400(cliente):
    respuesta = cliente.post("/texto/api/codificar", data="{roto", content_type="application/json")
    assert respuesta.status_code == 400
    assert "JSON valido" in respuesta.get_json()["error"]


def test_bug06_cuerpoVacioConCabeceraJsonSigueSiendoFormularioVacio(cliente):
    respuesta = cliente.post("/texto/api/codificar", data="", content_type="application/json")
    assert respuesta.status_code != 500


def test_bug10_sustitutoSueltoDevuelveMensajePropio(cliente):
    respuesta = cliente.post("/texto/api/codificar", data='{"texto": "\\udcff", "formato": "base64"}', content_type="application/json")
    assert respuesta.status_code == 400
    assert "caracteres no validos" in respuesta.get_json()["error"]


def test_bug10_qrDemasiadoLargo():
    with pytest.raises(ValueError, match="demasiado largo"):
        logicUtilidades.generarQr("a" * 5000)


# --- BUG-09: ofuscador con caracteres fuera del BMP -----------------------------------------

def test_bug09_charcodeUsaParesSustitutos():
    resultado = logicJson.ofuscarJavascript("x\U0001F600", "charcode")["resultado"]
    assert resultado == "eval(String.fromCharCode(120,55357,56832));"


# --- PERF-01: comparador de textos ----------------------------------------------------------

def test_perf01_demasiadasLineasRechazadas():
    texto = "linea\n" * logicTexto.MAX_LINEAS_COMPARACION
    with pytest.raises(ValueError, match="lineas"):
        logicTexto.compararTextos(texto, "otro")


def test_perf01_textoNormalSigueComparando():
    assert logicTexto.compararTextos("a\nb", "a\nc")["similitud"] > 0


# --- dominios de longitud imposible (fallos de la bateria de robustez) ----------------------

@pytest.mark.parametrize("funcion", [logicOsint.comprobarSpf, logicOsint.comprobarDmarc, recon.comprobarTransferenciaZona])
def test_dominioDemasiadoLargoRechazadoAlInstante(funcion):
    inicio = time.monotonic()
    with pytest.raises(ValueError, match="maximo"):
        funcion("a" * 1_000_000)
    assert time.monotonic() - inicio < 1


def test_dkimValidaElNombreCompletoConSelector():
    with pytest.raises(ValueError, match="maximo"):
        logicOsint.comprobarDkim("ejemplo.com", "s" * 300)


def test_etiquetaDeDominioDemasiadoLarga():
    with pytest.raises(ValueError, match="parte del dominio"):
        logicOsint.validarLongitudDominio("a" * 64 + ".com")


# --- PERF-13: lecturas acotadas y consultas de red en paralelo ------------------------------

class _RespuestaUrllib:
    """Respuesta de urllib simulada que devuelve un cuerpo fijo."""

    def __init__(self, cuerpo: bytes):
        self._cuerpo = cuerpo

    def read(self, cantidad: int = -1) -> bytes:
        return self._cuerpo if cantidad < 0 else self._cuerpo[:cantidad]


def test_perf13_leerJsonLimitadoRechazaRespuestasEnormes():
    with pytest.raises(ValueError, match="supera el maximo"):
        logicOsint.leerJsonLimitado(_RespuestaUrllib(b"[" + b"1," * 1000 + b"1]"), 100)


def test_perf13_leerJsonLimitadoDecodifica():
    assert logicOsint.leerJsonLimitado(_RespuestaUrllib(b'{"a": 1}'), 100) == {"a": 1}


def test_perf13_propagacionDnsConsultaEnParalelo(monkeypatch):
    def resolverLento(ipResolver, dominio, tipoRegistro):
        time.sleep(0.5)
        return ["1.2.3.4"]

    monkeypatch.setattr(logicOsint, "_consultarResolver", resolverLento)
    inicio = time.monotonic()
    resultado = logicOsint.comprobarPropagacionDns("ejemplo.com", "A")
    assert time.monotonic() - inicio < 0.5 * len(logicOsint.RESOLVERS_PUBLICOS) - 0.2
    assert list(resultado["resultadosPorResolver"]) == list(logicOsint.RESOLVERS_PUBLICOS)
    assert resultado["propagado"] is True


def test_perf13_dnsInversoConTimeout(monkeypatch):
    monkeypatch.setattr(logicOsint.Config, "osintTimeoutSegundos", 0.2)
    monkeypatch.setattr(logicOsint.socket, "gethostbyaddr", lambda ip: time.sleep(1))
    with pytest.raises(ValueError, match="no respondio"):
        logicOsint.reverseDnsLookup("8.8.8.8")


# --- PERF-10: estaticos versionados y cacheables --------------------------------------------

def test_perf10_estaticosVersionadosYConCacheLarga(cliente):
    import re as expresiones

    html = cliente.get("/").get_data(as_text=True)
    urlCss = expresiones.search(r"/static/css/style\.css\?v=\d+", html).group()
    respuesta = cliente.get(urlCss)
    assert respuesta.status_code == 200
    assert "max-age=31536000" in respuesta.headers["Cache-Control"]
