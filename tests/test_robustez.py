"""Batería de robustez sobre el catalogo completo de herramientas.

Se parametriza sobre ``obtenerHerramientas()``, asi que cualquier herramienta nueva queda
cubierta sin tocar este archivo. Todo el modulo corre con la red bloqueada a nivel de socket:
ninguna prueba sale a internet, y lo que intente conectarse recibe un error de conexion.
"""
import io
import json
import random
import socket
import ssl
import time

import pytest

from app import app, limiter
from catalogo import CATEGORIAS, obtenerHerramientas
from config import Config

HERRAMIENTAS = obtenerHerramientas()
CAMPOS_POR_HERRAMIENTA = {}
for _categoria in CATEGORIAS:
    import importlib

    _tools = importlib.import_module(f"categories.{_categoria['blueprint']}.routes").TOOLS
    for _slug, _tool in _tools.items():
        CAMPOS_POR_HERRAMIENTA[(_categoria["slug"], _slug)] = _tool["campos"]

HERRAMIENTAS_CON_ARCHIVO = [
    herramienta
    for herramienta in HERRAMIENTAS
    if any(campo["tipo"] == "file" for campo in CAMPOS_POR_HERRAMIENTA[(herramienta["categoriaSlug"], herramienta["slug"])])
]
HERRAMIENTAS_DE_RED = [
    herramienta
    for herramienta in HERRAMIENTAS
    if herramienta["categoriaSlug"] == "osint"
    or (herramienta["categoriaSlug"] == "utilidades" and herramienta["slug"] in {
        "internet-downloader", "descargador-video", "url-directa-video",
        "descargador-paginas-web", "probador-api",
    })
]

SEGUNDOS_MAXIMOS = 15
UN_MEGA = 1024 * 1024


def _idHerramienta(herramienta):
    return herramienta["categoriaSlug"] + "/" + herramienta["slug"]


def _urlApi(herramienta):
    return f"/{herramienta['categoriaSlug']}/api/{herramienta['slug']}"


def _campos(herramienta):
    return CAMPOS_POR_HERRAMIENTA[(herramienta["categoriaSlug"], herramienta["slug"])]


def _nombresDeCampos(herramienta):
    nombres = [campo["nombre"] for campo in _campos(herramienta) if campo["tipo"] != "file"]
    return nombres or ["campo"]


_CONNECT_ORIGINAL = socket.socket.connect
_CONNECT_EX_ORIGINAL = socket.socket.connect_ex
_GETADDRINFO_ORIGINAL = socket.getaddrinfo
_CREATE_CONNECTION_ORIGINAL = socket.create_connection
_IP_PUBLICA_FALSA = "93.184.216.34"
_HOSTS_LOCALES = {None, "", "localhost", "127.0.0.1", "::1"}


def _esDireccionLocal(direccion):
    """Indica si una direccion (host, puerto) es de este equipo.

    trio (usado por holehe) abre un par de sockets locales para despertar su bucle: bloquearlos
    rompe la herramienta por motivos ajenos a la red real.
    """
    host = direccion[0] if isinstance(direccion, tuple) and direccion else direccion
    return host in _HOSTS_LOCALES


def _instalarRed(monkeypatch, fabricaError, resolverDns):
    """Sustituye las funciones de red por dobles que fallan sin salir a internet.

    Args:
        monkeypatch: Fixture de pytest con la que se aplican (y revierten) los parches.
        fabricaError: Funcion sin argumentos que crea la excepcion a lanzar al conectar o enviar.
        resolverDns: Si es True, la resolucion de nombres devuelve una IP publica ficticia para
            que la herramienta llegue a la fase de conexion; si es False, falla con gaierror
            (comportamiento real de un nombre que no resuelve).
    """

    def _conectar(self, direccion, *args, **kwargs):
        if _esDireccionLocal(direccion):
            return _CONNECT_ORIGINAL(self, direccion, *args, **kwargs)
        raise fabricaError()

    def _conectarEx(self, direccion, *args, **kwargs):
        # connect_ex real no lanza ante fallos de red: devuelve el errno (110 timeout, 111 rechazada)
        if _esDireccionLocal(direccion):
            return _CONNECT_EX_ORIGINAL(self, direccion, *args, **kwargs)
        return getattr(fabricaError(), "errno", None) or 111

    def _crearConexion(direccion, *args, **kwargs):
        if _esDireccionLocal(direccion):
            return _CREATE_CONNECTION_ORIGINAL(direccion, *args, **kwargs)
        raise fabricaError()

    def _resolver(host, puerto=None, *args, **kwargs):
        if host in _HOSTS_LOCALES:
            return _GETADDRINFO_ORIGINAL(host, puerto, *args, **kwargs)
        if isinstance(host, str):
            # reproduce el UnicodeError real de getaddrinfo con etiquetas imposibles
            host.encode("idna")
        if resolverDns:
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (_IP_PUBLICA_FALSA, puerto or 0))]
        raise socket.gaierror(-2, "Name or service not known")

    def _rechazar(*args, **kwargs):
        raise fabricaError()

    def _resolverInversa(*args, **kwargs):
        # gethostbyaddr solo falla en la practica con herror (sin PTR) o gaierror
        if resolverDns:
            raise socket.herror(1, "Unknown host")
        raise socket.gaierror(-2, "Name or service not known")

    monkeypatch.setattr(socket.socket, "connect", _conectar)
    monkeypatch.setattr(socket.socket, "connect_ex", _conectarEx)
    monkeypatch.setattr(socket.socket, "sendto", _rechazar)
    monkeypatch.setattr(socket, "create_connection", _crearConexion)
    monkeypatch.setattr(socket, "getaddrinfo", _resolver)
    monkeypatch.setattr(socket, "gethostbyname", lambda host: _resolver(host)[0][4][0])
    monkeypatch.setattr(socket, "gethostbyaddr", _resolverInversa)


@pytest.fixture(autouse=True)
def sinLimiteYSinRed(monkeypatch):
    """Desactiva el limitador y bloquea toda salida de red durante la prueba.

    Por defecto los nombres no resuelven (gaierror) y cualquier conexion o datagrama externo
    recibe ConnectionRefusedError, de modo que ninguna herramienta puede hablar con internet.
    """
    estadoAnterior = limiter.enabled
    limiter.enabled = False
    _instalarRed(monkeypatch, lambda: ConnectionRefusedError("red bloqueada en los tests"), resolverDns=False)
    yield
    limiter.enabled = estadoAnterior


@pytest.fixture
def cliente():
    """Cliente de pruebas de Flask con el limitador a cero."""
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _comprobarRespuestaControlada(respuesta, inicio, permitirGateway=False):
    """Verifica que la respuesta no es un 500, no filtra trazas y llego a tiempo.

    Args:
        respuesta: Respuesta del cliente de pruebas.
        inicio: Marca de tiempo (time.perf_counter) de antes de la peticion.
        permitirGateway: Acepta 502/503/504 como fallo controlado de un servicio externo.
    """
    duracion = time.perf_counter() - inicio
    texto = respuesta.get_data().decode("utf-8", errors="replace")

    maximo = 504 if permitirGateway else 499
    assert respuesta.status_code != 500, f"500: {texto[:300]}"
    assert respuesta.status_code <= maximo, f"{respuesta.status_code}: {texto[:300]}"
    assert "Traceback (most recent call last)" not in texto
    assert 'File "' not in texto
    assert duracion < SEGUNDOS_MAXIMOS, f"tardo {duracion:.1f} s"
    if respuesta.status_code >= 400 and "/api/" in respuesta.request.path:
        assert respuesta.is_json, f"error no JSON: {texto[:200]}"
        assert "error" in respuesta.get_json()


# ---------------------------------------------------------------------------
# 1. Paginas
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ruta", ["/", "/healthz", "/ajustes"])
def test_paginasGlobalesResponden200(cliente, ruta):
    """Portada, healthcheck y ajustes responden 200."""
    assert cliente.get(ruta).status_code == 200


@pytest.mark.parametrize("categoria", CATEGORIAS, ids=lambda c: c["slug"])
def test_cadaCategoriaResponde200(cliente, categoria):
    """El indice de cada categoria registrada responde 200 con y sin barra final."""
    assert cliente.get(f"/{categoria['slug']}/").status_code == 200
    assert cliente.get(f"/{categoria['slug']}", follow_redirects=True).status_code == 200


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_cadaHerramientaResponde200(cliente, herramienta):
    """La pagina de cada herramienta responde 200 y contiene su formulario."""
    respuesta = cliente.get(f"/{herramienta['categoriaSlug']}/{herramienta['slug']}")

    assert respuesta.status_code == 200
    assert "formHerramienta" in respuesta.get_data(as_text=True)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_cadaHerramientaTieneRutaApiPost(herramienta):
    """Cada herramienta del catalogo tiene su ruta /api/<slug> que acepta POST."""
    reglas = {regla.rule: regla.methods for regla in app.url_map.iter_rules()}

    assert "POST" in reglas.get(_urlApi(herramienta), set())


# ---------------------------------------------------------------------------
# 2. Fuzzing de formularios y JSON sobre todas las herramientas
# ---------------------------------------------------------------------------

def _rellenar(herramienta, valor):
    return {nombre: valor for nombre in _nombresDeCampos(herramienta)}


def _enviarJson(cliente, herramienta, cuerpo):
    return cliente.post(_urlApi(herramienta), json=cuerpo)


PAYLOADS_JSON = {
    "jsonVacio": lambda h: {},
    "camposAusentes": lambda h: {"campoQueNoExiste": "x"},
    "nulos": lambda h: _rellenar(h, None),
    "cadenaVacia": lambda h: _rellenar(h, ""),
    "soloEspacios": lambda h: _rellenar(h, "   \t\n  "),
    "textoBasura": lambda h: _rellenar(h, "!@#$%^&*(){}[]<>|\\;'\"`~ ' OR 1=1 --"),
    "inyeccionPlantilla": lambda h: _rellenar(h, "{{7*7}}${7*7}<script>alert(1)</script>"),
    "rutaYComandos": lambda h: _rellenar(h, "../../etc/passwd; rm -rf / | $(id) `id`"),
    "unicodeRaro": lambda h: _rellenar(h, "ñ日本語😀\u202e\u0000\ufeff\u200b"),
    "surrogadoSuelto": lambda h: _rellenar(h, "\ud800\udfff\ud800"),
    "numeroEntero": lambda h: _rellenar(h, 12345),
    "numeroNegativo": lambda h: _rellenar(h, -1),
    "cero": lambda h: _rellenar(h, 0),
    "decimal": lambda h: _rellenar(h, 1.5),
    "decimalEnorme": lambda h: _rellenar(h, 1e308),
    "notacionNanTexto": lambda h: _rellenar(h, "NaN"),
    "infinitoTexto": lambda h: _rellenar(h, "Infinity"),
    "booleano": lambda h: _rellenar(h, True),
    "lista": lambda h: _rellenar(h, [1, 2, 3]),
    "listaVacia": lambda h: _rellenar(h, []),
    "objeto": lambda h: _rellenar(h, {"a": {"b": 1}}),
    "enteroGigante": lambda h: _rellenar(h, 10 ** 400),
    "valorEnormeComoTexto": lambda h: _rellenar(h, "9" * 4000),
    "numeroGrandeUtil": lambda h: _rellenar(h, 999_999_999),
    "texto100Kb": lambda h: _rellenar(h, "A" * 100_000),
    "textoEnLimite": lambda h: _rellenar(h, "A" * Config.maxCaracteresCampo),
    "texto1MbSobreLimite": lambda h: _rellenar(h, "A" * (UN_MEGA + 1)),
    "textoMultilinea": lambda h: _rellenar(h, "linea\r\n" * 50_000),
    "anidamientoProfundo": lambda h: _rellenar(h, json.loads("[" * 200 + "]" * 200)),
}


@pytest.mark.parametrize("payload", sorted(PAYLOADS_JSON))
@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_herramienta_conEntradaJsonHostil_respondeControlado(cliente, herramienta, payload):
    """Ninguna herramienta devuelve 500 ni traza con entradas JSON hostiles, vacias o de tipo erroneo."""
    cuerpo = PAYLOADS_JSON[payload](herramienta)

    inicio = time.perf_counter()
    respuesta = _enviarJson(cliente, herramienta, cuerpo)

    _comprobarRespuestaControlada(respuesta, inicio)


PAYLOADS_CUERPO_CRUDO = {
    "formularioVacio": (b"", "application/x-www-form-urlencoded"),
    "formularioUtf8Invalido": (b"\xff\xfe=\x80\x81&\xc3\x28=\xa0\xa1&x=%ff%fe%00", "application/x-www-form-urlencoded"),
    "jsonUtf8Invalido": (b'{"a":"\xff\xfe\x80"}', "application/json"),
    "jsonTruncado": (b'{"a": "b', "application/json"),
    "jsonNoObjetoLista": (b"[1,2,3]", "application/json"),
    "jsonNoObjetoTexto": (b'"hola"', "application/json"),
    "jsonNoObjetoNumero": (b"42", "application/json"),
    "jsonNoObjetoNull": (b"null", "application/json"),
    "jsonVacioConCabecera": (b"", "application/json"),
    "binarioAleatorio": (bytes(random.Random(7).randrange(256) for _ in range(4096)), "application/octet-stream"),
    "binarioComoJson": (bytes(random.Random(8).randrange(256) for _ in range(4096)), "application/json"),
    "binarioComoFormulario": (bytes(random.Random(9).randrange(256) for _ in range(4096)), "application/x-www-form-urlencoded"),
    "textoPlano": (b"hola=mundo", "text/plain"),
    "xml": (b"<a><b>1</b></a>", "application/xml"),
    "multipartRoto": (b"--x\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nzz", "multipart/form-data; boundary=x"),
    "multipartSinBoundary": (b"abc", "multipart/form-data"),
    "formularioMuyLargo": (b"a=" + b"A" * UN_MEGA, "application/x-www-form-urlencoded"),
    "formularioMuchosCampos": (("&".join(f"c{indice}=1" for indice in range(20_000))).encode(), "application/x-www-form-urlencoded"),
}


@pytest.mark.parametrize("payload", sorted(PAYLOADS_CUERPO_CRUDO))
@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_herramienta_conCuerpoCrudoInvalido_respondeControlado(cliente, herramienta, payload):
    """Cuerpos binarios, UTF-8 invalido, JSON roto o con tipo de contenido erroneo no producen 500."""
    cuerpo, tipoContenido = PAYLOADS_CUERPO_CRUDO[payload]

    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data=cuerpo, content_type=tipoContenido)

    _comprobarRespuestaControlada(respuesta, inicio)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_herramienta_conEnteroDeMasDe4300Digitos_respondeControlado(cliente, herramienta):
    """Un entero JSON de 5000 digitos (supera el limite de conversion a texto de Python) no produce 500."""
    campos = ", ".join(f'"{nombre}": {"9" * 5000}' for nombre in _nombresDeCampos(herramienta))

    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data=("{" + campos + "}").encode(), content_type="application/json")

    _comprobarRespuestaControlada(respuesta, inicio)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_herramienta_conFormularioDeTextoBasura_respondeControlado(cliente, herramienta):
    """El envio como formulario clasico (no JSON) con basura en todos los campos no produce 500."""
    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data=_rellenar(herramienta, "<<'\"\\x00;--"))

    _comprobarRespuestaControlada(respuesta, inicio)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_herramienta_conFormulario1Mb_respondeControlado(cliente, herramienta):
    """Un formulario con campos de 1 MB (por encima del maximo por campo) se rechaza sin 500."""
    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data=_rellenar(herramienta, "B" * (UN_MEGA + 1)))

    _comprobarRespuestaControlada(respuesta, inicio)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_herramienta_conCamposDeArchivoSustituidosPorTexto_respondeControlado(cliente, herramienta):
    """Enviar texto donde se espera un archivo, y un archivo donde se espera texto, no produce 500."""
    archivos = {nombre: (io.BytesIO(b"contenido"), "x.txt") for nombre in _nombresDeCampos(herramienta)}
    campoArchivo = {campo["nombre"]: "esto no es un archivo" for campo in _campos(herramienta) if campo["tipo"] == "file"}

    inicio = time.perf_counter()
    respuestaTextoComoArchivo = cliente.post(_urlApi(herramienta), data=campoArchivo)
    _comprobarRespuestaControlada(respuestaTextoComoArchivo, inicio)

    inicio = time.perf_counter()
    respuestaArchivoComoTexto = cliente.post(_urlApi(herramienta), data=archivos, content_type="multipart/form-data")
    _comprobarRespuestaControlada(respuestaArchivoComoTexto, inicio)


# ---------------------------------------------------------------------------
# 3. Subidas de archivo
# ---------------------------------------------------------------------------

def _datosSubida(herramienta, contenido, nombreArchivo):
    datos = {}
    for campo in _campos(herramienta):
        if campo["tipo"] == "file":
            datos[campo["nombre"]] = (io.BytesIO(contenido), nombreArchivo)
    return datos


NOMBRES_PELIGROSOS = {
    "trasversalPosix": "../../../../etc/passwd",
    "trasversalWindows": "..\\..\\..\\windows\\system32\\config\\sam",
    "rutaAbsoluta": "/etc/shadow",
    "unidadWindows": "C:\\Windows\\win.ini",
    "bytesNulos": "foto.png\x00.exe",
    "nombreMuyLargo": "a" * 5000 + ".png",
    "unicodeRaro": "\u202egnp.exe\U0001F600.png",
    "puntos": "....//....//x",
    "vacio": "",
}


@pytest.mark.parametrize("nombreClave", sorted(NOMBRES_PELIGROSOS))
@pytest.mark.parametrize("herramienta", HERRAMIENTAS_CON_ARCHIVO, ids=_idHerramienta)
def test_subida_conNombreDeArchivoPeligroso_respondeControlado(cliente, herramienta, nombreClave):
    """Nombres con path traversal, bytes nulos o longitud extrema no producen 500 ni escriben fuera."""
    datos = _datosSubida(herramienta, b"contenido de prueba", NOMBRES_PELIGROSOS[nombreClave])

    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data=datos, content_type="multipart/form-data")

    _comprobarRespuestaControlada(respuesta, inicio)
    assert "root:x:0" not in respuesta.get_data(as_text=True)


CONTENIDOS_ARCHIVO = {
    "vacio": b"",
    "unByte": b"\x00",
    "ceros64Kb": b"\x00" * 65536,
    "aleatorio": bytes(random.Random(42).randrange(256) for _ in range(8192)),
    "utf8Invalido": b"\xff\xfe\xfd\x80\x81\xc3\x28\xa0\xa1",
    "texto": "ñandú 日本語".encode("utf-8"),
    "pngTruncado": b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR",
    "jpegTruncado": b"\xff\xd8\xff\xe0\x00\x10JFIF\x00",
    "sqliteTruncado": b"SQLite format 3\x00" + b"\x00" * 20,
    "sqliteBasura": b"SQLite format 3\x00" + bytes(random.Random(5).randrange(256) for _ in range(4096)),
    "zipTruncado": b"PK\x03\x04\x14\x00\x00\x00",
    "pdfTruncado": b"%PDF-1.7\n1 0 obj\n<<",
    "gif": b"GIF89a\x01\x00\x01\x00",
    "svgConEntidades": b'<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "aaaa">]><svg>&a;</svg>',
}


@pytest.mark.parametrize("contenidoClave", sorted(CONTENIDOS_ARCHIVO))
@pytest.mark.parametrize("herramienta", HERRAMIENTAS_CON_ARCHIVO, ids=_idHerramienta)
def test_subida_conContenidoInvalidoOVacio_respondeControlado(cliente, herramienta, contenidoClave):
    """Archivos vacios, truncados o con contenido que no coincide con su formato no producen 500."""
    datos = _datosSubida(herramienta, CONTENIDOS_ARCHIVO[contenidoClave], "prueba.bin")

    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data=datos, content_type="multipart/form-data")

    _comprobarRespuestaControlada(respuesta, inicio)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS_CON_ARCHIVO, ids=_idHerramienta)
def test_subida_sinArchivo_respondeControlado(cliente, herramienta):
    """Un multipart sin ninguna parte de archivo se rechaza con un 4xx JSON, no con 500."""
    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), data={"otro": "x"}, content_type="multipart/form-data")

    _comprobarRespuestaControlada(respuesta, inicio)
    assert 400 <= respuesta.status_code < 500


@pytest.mark.parametrize("herramienta", HERRAMIENTAS_CON_ARCHIVO, ids=_idHerramienta)
def test_subida_porEncimaDelLimite_responde413Json(cliente, herramienta):
    """Un archivo mayor que el maximo configurado se rechaza con 413 y cuerpo JSON controlado."""
    contenido = b"\x00" * (Config.maxContentLength + 1)
    datos = _datosSubida(herramienta, contenido, "enorme.bin")

    respuesta = cliente.post(_urlApi(herramienta), data=datos, content_type="multipart/form-data")

    assert respuesta.status_code == 413
    assert respuesta.is_json
    assert respuesta.get_json()["codigo"] == 413
    assert "Traceback" not in respuesta.get_data(as_text=True)


def test_subida_justoEnElLimite_noSeRechazaPorTamano(cliente):
    """Un cuerpo algo por debajo del maximo no dispara el 413 (el limite es sobre el cuerpo completo)."""
    contenido = b"\x00" * (Config.maxContentLength - 4096)

    respuesta = cliente.post("/archivos/api/generar-hashes", data={"archivo": (io.BytesIO(contenido), "casi.bin")}, content_type="multipart/form-data")

    assert respuesta.status_code == 200


def test_cuerpoJsonPorEncimaDelLimite_responde413Json(cliente):
    """Un JSON mayor que el maximo de subida se rechaza con 413 JSON, no con 500."""
    cuerpo = b'{"texto": "' + b"A" * (Config.maxContentLength + 1) + b'"}'

    respuesta = cliente.post("/texto/api/codificar", data=cuerpo, content_type="application/json")

    assert respuesta.status_code == 413
    assert respuesta.is_json


# ---------------------------------------------------------------------------
# 4. Rutas inexistentes y metodos no permitidos
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("ruta", [
    "/no-existe", "/redes/no-existe", "/archivos/../../etc/passwd", "/%2e%2e/%2e%2e/etc/passwd",
    "/static/../config.ini", "/static/%2e%2e/config.ini", "/static/..%2fconfig.ini",
    "/static/no-existe.css", "/redes/%00", "/" + "a" * 5000, "/redes/" + "a" * 5000, "/nonexistent/api/x",
    "/.env", "/.git/config", "/app.py",
])
def test_rutaInexistente_responde404SinFiltrarContenido(cliente, ruta):
    """Rutas inexistentes o que intentan salir del directorio estatico dan 404 (o 4xx) sin filtrar archivos."""
    respuesta = cliente.get(ruta)

    assert 400 <= respuesta.status_code < 500
    texto = respuesta.get_data(as_text=True)
    assert "secretKey" not in texto
    assert "Traceback" not in texto
    assert "root:x:0" not in texto


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_apiConGet_responde405Json(cliente, herramienta):
    """Un GET sobre la ruta API de una herramienta responde 405 con JSON."""
    respuesta = cliente.get(_urlApi(herramienta))

    assert respuesta.status_code == 405
    assert respuesta.is_json
    assert respuesta.get_json()["codigo"] == 405


@pytest.mark.parametrize("metodo", ["put", "delete", "patch"])
@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_apiConOtrosMetodos_responde405(cliente, herramienta, metodo):
    """PUT, DELETE y PATCH sobre la API de una herramienta responden 405."""
    respuesta = getattr(cliente, metodo)(_urlApi(herramienta), json={})

    assert respuesta.status_code == 405


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_paginaDeHerramientaConPost_responde405(cliente, herramienta):
    """La pagina HTML de una herramienta no acepta POST."""
    respuesta = cliente.post(f"/{herramienta['categoriaSlug']}/{herramienta['slug']}", data={})

    assert respuesta.status_code == 405


@pytest.mark.parametrize("categoria", CATEGORIAS, ids=lambda c: c["slug"])
def test_apiInexistenteDeCategoria_responde404Json(cliente, categoria):
    """Una ruta /api/ inexistente dentro de cada categoria da 404 con JSON."""
    respuesta = cliente.post(f"/{categoria['slug']}/api/herramienta-que-no-existe", json={})

    assert respuesta.status_code == 404
    assert respuesta.is_json


@pytest.mark.parametrize("categoria", CATEGORIAS, ids=lambda c: c["slug"])
def test_herramientaInexistenteEnCategoria_responde404(cliente, categoria):
    """Una herramienta inexistente en una categoria devuelve 404 y no 500."""
    respuesta = cliente.get(f"/{categoria['slug']}/herramienta-que-no-existe")

    assert respuesta.status_code == 404


@pytest.mark.parametrize("metodo", ["post", "put", "delete"])
@pytest.mark.parametrize("ruta", ["/", "/healthz", "/redes/", "/ajustes"])
def test_paginasConMetodoNoPermitido_responde405(cliente, ruta, metodo):
    """Las paginas de solo lectura rechazan POST, PUT y DELETE con 405."""
    assert getattr(cliente, metodo)(ruta).status_code == 405


# ---------------------------------------------------------------------------
# 5. Herramientas de red con fallos simulados
# ---------------------------------------------------------------------------

VALORES_VALIDOS_POR_CAMPO = {
    "dominio": "example.com",
    "ip": "8.8.8.8",
    "host": "example.com",
    "usuario": "usuarioDePrueba",
    "email": "alguien@example.com",
    "url": "https://example.com/",
    "selector": "default",
    "puertos": "80,443",
    "claveApi": "abc",
    "claveSecreta": "def",
}

FALLOS_DE_RED = {
    "timeout": lambda: socket.timeout("timed out"),
    "timeoutBuiltin": lambda: TimeoutError("timed out"),
    "conexionRechazada": lambda: ConnectionRefusedError("rechazada"),
    "conexionReiniciada": lambda: ConnectionResetError("reset"),
    "conexionAbortada": lambda: ConnectionAbortedError("abortada"),
    "dnsNoResuelve": lambda: socket.gaierror(-2, "Name or service not known"),
    "hostInaccesible": lambda: OSError(113, "No route to host"),
    "redInaccesible": lambda: OSError(101, "Network is unreachable"),
    "errorTls": lambda: ssl.SSLError("CERTIFICATE_VERIFY_FAILED"),
    "socketError": lambda: socket.herror(1, "host error"),
}


def _valoresValidos(herramienta):
    valores = {}
    for campo in _campos(herramienta):
        if campo["tipo"] == "select":
            valores[campo["nombre"]] = campo["opciones"][0] if campo.get("opciones") else ""
        elif campo["tipo"] != "file":
            valores[campo["nombre"]] = VALORES_VALIDOS_POR_CAMPO.get(campo["nombre"], "1")
    return valores


@pytest.mark.parametrize("fallo", sorted(FALLOS_DE_RED))
@pytest.mark.parametrize("herramienta", HERRAMIENTAS_DE_RED, ids=_idHerramienta)
def test_herramientaDeRed_conFalloDeConexion_respondeControlado(cliente, monkeypatch, herramienta, fallo):
    """Con entrada valida y la red fallando de cada forma posible, la herramienta no devuelve 500."""
    _instalarRed(monkeypatch, FALLOS_DE_RED[fallo], resolverDns=fallo != "dnsNoResuelve")

    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), json=_valoresValidos(herramienta))

    _comprobarRespuestaControlada(respuesta, inicio, permitirGateway=True)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS_DE_RED, ids=_idHerramienta)
def test_herramientaDeRed_sinRed_noCuelgaYNoFiltraTraza(cliente, herramienta):
    """Con la red bloqueada por la fixture, cada herramienta de red termina rapido y sin traza."""
    inicio = time.perf_counter()
    respuesta = cliente.post(_urlApi(herramienta), json=_valoresValidos(herramienta))

    _comprobarRespuestaControlada(respuesta, inicio, permitirGateway=True)
