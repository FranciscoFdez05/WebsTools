"""Panel Dev (logs, procesos, sandbox), modo mantenimiento y ajustes booleanos del sandbox."""

import logging
import subprocess
import sys
import threading
import time

import pytest

import ajustes_limites
import modos
import registro_logs
import registro_procesos
from app import app, limiter
from categories.archivos import sandbox
from config import Config
from dev_routes import VISTAS_DEV

REMOTO = {"REMOTE_ADDR": "192.168.1.20"}
LOCAL = {"REMOTE_ADDR": "127.0.0.1"}
# con contrasena, el administrador se identifica por HTTP Basic (lo que usan curl y scripts)
ADMIN = ("admin", "secreta")
DORMIR = [sys.executable, "-c", "import time; time.sleep(30)"]


@pytest.fixture
def cliente(monkeypatch):
    """Cliente sin contrasena de Ajustes: desde 127.0.0.1 es administrador, desde la red no."""
    monkeypatch.setattr(Config, "ajustesPassword", "")
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def conPassword(monkeypatch):
    """Ajustes con contrasena: desde la red sin sesion no se es administrador."""
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")


@pytest.fixture
def registro(monkeypatch):
    """Un registro de procesos propio por test."""
    propio = registro_procesos.RegistroProcesos()
    monkeypatch.setattr(registro_procesos, "registro", propio)
    return propio


def _logger(buffer: registro_logs.BufferLogs, nombre: str) -> logging.Logger:
    logger = logging.getLogger(f"pruebas.{nombre}")
    logger.handlers = [buffer]
    logger.setLevel(logging.DEBUG)
    logger.propagate = False
    return logger


def _esperar(condicion, segundos: float = 10.0):
    limite = time.monotonic() + segundos
    while time.monotonic() < limite:
        valor = condicion()
        if valor:
            return valor
        time.sleep(0.02)
    pytest.fail("la condicion no se cumplio a tiempo")


# --- BufferLogs --------------------------------------------------------------


def test_buffer_guardaYDevuelveSoloLasNuevas():
    buffer = registro_logs.BufferLogs(10, logging.DEBUG)
    logger = _logger(buffer, "nuevas")
    logger.info("uno")
    logger.warning("dos")

    primera = buffer.leer()
    assert [linea["mensaje"] for linea in primera["lineas"]] == ["uno", "dos"]
    assert primera["lineas"][1]["nivel"] == "WARNING" and primera["lineas"][1]["origen"] == "pruebas.nuevas"

    logger.error("tres")
    segunda = buffer.leer(desde=primera["ultimoId"])
    assert [linea["mensaje"] for linea in segunda["lineas"]] == ["tres"]


def test_buffer_filtraPorNivelYTexto():
    buffer = registro_logs.BufferLogs(10, logging.DEBUG)
    logger = _logger(buffer, "filtros")
    logger.debug("detalle")
    logger.info("Usuario conectado")
    logger.error("fallo de disco")

    assert [linea["mensaje"] for linea in buffer.leer(nivelMinimo="WARNING")["lineas"]] == ["fallo de disco"]
    assert [linea["mensaje"] for linea in buffer.leer(texto="USUARIO")["lineas"]] == ["Usuario conectado"]
    # un nivel desconocido no filtra nada en vez de fallar
    assert len(buffer.leer(nivelMinimo="RARO")["lineas"]) == 3
    # el ultimoId avanza aunque el filtro no devuelva nada: no se revisan otra vez
    assert buffer.leer(texto="no existe")["ultimoId"] == 3


def test_buffer_respetaSuNivelMinimo():
    buffer = registro_logs.BufferLogs(10, logging.WARNING)
    logger = _logger(buffer, "nivel")
    logger.info("no entra")
    logger.warning("si entra")

    assert [linea["mensaje"] for linea in buffer.leer()["lineas"]] == ["si entra"]


def test_buffer_descartaLasAntiguasYLoAvisa():
    buffer = registro_logs.BufferLogs(3, logging.DEBUG)
    logger = _logger(buffer, "rotacion")
    for numero in range(5):
        logger.info("linea %s", numero)

    resultado = buffer.leer()
    assert [linea["mensaje"] for linea in resultado["lineas"]] == ["linea 2", "linea 3", "linea 4"]
    assert resultado["descartadas"] is True
    assert buffer.leer(desde=4)["descartadas"] is False


def test_buffer_incluyeLaTrazaYRecortaLineasEnormes():
    buffer = registro_logs.BufferLogs(5, logging.DEBUG)
    logger = _logger(buffer, "traza")
    try:
        raise ValueError("roto")
    except ValueError:
        logger.exception("fallo")
    logger.info("x" * (registro_logs.MAX_CARACTERES_LINEA + 100))

    lineas = buffer.leer()["lineas"]
    assert "ValueError: roto" in lineas[0]["mensaje"]
    assert len(lineas[1]["mensaje"]) == registro_logs.MAX_CARACTERES_LINEA


def test_buffer_quitaColoresYOmiteElRefrescoDelPanel():
    buffer = registro_logs.BufferLogs(5, logging.DEBUG)
    for mensaje in ('127.0.0.1 - - "GET /api/dev/logs?desde=3 HTTP/1.1" 200 -', '127.0.0.1 - - "GET /herramienta HTTP/1.1" 200 -'):
        buffer.handle(logging.makeLogRecord({"name": "werkzeug", "levelno": logging.INFO, "levelname": "INFO", "msg": mensaje}))
    _logger(buffer, "colores").warning("\x1b[31m\x1b[1maviso\x1b[0m")

    assert [linea["mensaje"] for linea in buffer.leer()["lineas"]] == [
        '127.0.0.1 - - "GET /herramienta HTTP/1.1" 200 -', "aviso",
    ]


def test_buffer_limpiarNoReiniciaLaNumeracion():
    buffer = registro_logs.BufferLogs(5, logging.DEBUG)
    logger = _logger(buffer, "limpiar")
    logger.info("antes")
    buffer.limpiar()
    logger.info("despues")

    lineas = buffer.leer()["lineas"]
    assert len(buffer) == 1
    assert lineas[0]["id"] == 2


def test_instalar_mantieneLaConsolaYEsIdempotente(monkeypatch):
    monkeypatch.setattr(registro_logs, "buffer", registro_logs.BufferLogs(5, logging.INFO))
    raiz = logging.Logger("raizDePrueba", logging.WARNING)

    registro_logs.instalar(raiz)
    registro_logs.instalar(raiz)

    consolas = [handler for handler in raiz.handlers if isinstance(handler, logging.StreamHandler) and handler is not registro_logs.buffer]
    assert raiz.handlers.count(registro_logs.buffer) == 1
    assert len(consolas) == 1 and consolas[0].level == registro_logs.NIVEL_CONSOLA
    assert raiz.level == logging.INFO


# --- RegistroProcesos ---------------------------------------------------------


def test_seguimiento_quitaLaEntradaAunqueFalle(registro):
    with pytest.raises(RuntimeError), registro.seguimiento("prueba"):
        assert len(registro) == 1
        raise RuntimeError("fallo")

    assert len(registro) == 0


def test_matarSinPidOInexistente(registro):
    with registro.seguimiento("sinPid") as entrada:
        with pytest.raises(registro_procesos.ProcesoNoEncontrado):
            registro.matar(entrada.id)
    with pytest.raises(registro_procesos.ProcesoNoEncontrado):
        registro.matar(9999)


def test_desvincularImpideMatar(registro):
    llamadas = []
    with registro.seguimiento("desvinculado") as entrada:
        entrada.vincular(1234, lambda: llamadas.append("matado"))
        assert registro.listar()[0]["sePuedeMatar"] is True
        registro.desvincular(entrada)
        with pytest.raises(registro_procesos.ProcesoNoEncontrado):
            registro.matar(entrada.id)

    assert llamadas == []


def test_ejecutar_devuelveComoSubprocessRun(registro):
    resultado = registro_procesos.ejecutar(
        [sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"],
        herramienta="eco", input="hola", capture_output=True, text=True,
    )

    assert resultado.returncode == 0
    assert resultado.stdout.strip() == "HOLA"
    assert len(registro) == 0


def test_ejecutar_checkLanzaConCodigoDeError(registro):
    with pytest.raises(subprocess.CalledProcessError):
        registro_procesos.ejecutar([sys.executable, "-c", "raise SystemExit(3)"], herramienta="falla", check=True)


def test_ejecutar_plazoAgotadoMataElProceso(registro):
    inicio = time.monotonic()
    with pytest.raises(subprocess.TimeoutExpired):
        registro_procesos.ejecutar(DORMIR, herramienta="lento", timeout=0.5)

    assert time.monotonic() - inicio < 15
    assert len(registro) == 0


def test_ejecutar_seVeEnCursoYSePuedeMatar(registro):
    resultado = {}
    hilo = threading.Thread(target=lambda: resultado.setdefault(
        "proceso", registro_procesos.ejecutar(DORMIR, herramienta="dormir", timeout=60),
    ))
    hilo.start()

    enCurso = _esperar(lambda: [proceso for proceso in registro.listar() if proceso["pid"]])
    assert enCurso[0]["herramienta"] == "dormir" and enCurso[0]["sePuedeMatar"] is True
    registro.matar(enCurso[0]["id"])
    hilo.join(timeout=15)

    assert not hilo.is_alive()
    assert resultado["proceso"].returncode != 0
    assert len(registro) == 0


def test_ipDelClienteSoloDentroDeUnaPeticion(registro):
    registro.obtenerIp = lambda: "10.0.0.5"
    with registro.seguimiento("sinPeticion"):
        assert registro.listar()[0]["ip"] == ""
    with app.test_request_context("/"), registro.seguimiento("conPeticion"):
        assert registro.listar()[0]["ip"] == "10.0.0.5"


# --- sandbox en el registro ----------------------------------------------------


def test_solicitar_apuntaElAnalisisMientrasCorre(registro, monkeypatch):
    original = sandbox._lanzar
    vistos = {}

    def lanzarYMirar(nombre, peticion, plazo):
        vistos["procesos"] = registro.listar()
        vistos["entrada"] = sandbox._procesoActual.get()
        return original(nombre, peticion, plazo)

    monkeypatch.setattr(sandbox, "_lanzar", lanzarYMirar)
    sandbox.ejecutar("generarHashes", b"hola")

    assert [proceso["herramienta"] for proceso in vistos["procesos"]] == ["sandbox:generarHashes"]
    assert vistos["entrada"] is not None
    assert sandbox._procesoActual.get() is None
    assert len(registro) == 0


def test_apuntarHijo_vinculaYDesvinculaElPid(registro, monkeypatch):
    matados = []
    monkeypatch.setattr(sandbox.sandbox_fork, "_matarGrupo", matados.append)
    assert sandbox._apuntarHijo(None) is None

    with registro.seguimiento("sandbox:x") as entrada:
        avisar = sandbox._apuntarHijo(entrada)
        avisar(4321)
        assert registro.listar()[0]["pid"] == 4321
        registro.matar(entrada.id)
        avisar(None)
        assert entrada.matar is None

    assert matados == [4321]


def test_estadoPanelDelSandbox():
    estado = sandbox.estadoPanel()

    assert estado["ajustes"]["plazoSegundos"] == Config.sandboxPlazoSegundos
    assert set(estado["turnos"]) == {"enUso", "enEspera"}
    assert estado["servidorFork"]["enMarcha"] in (True, False)
    assert "generarHashes" in estado["herramientas"]


# --- modo mantenimiento ---------------------------------------------------------


def test_cambiarMantenimiento_guardaYConservaLaHora():
    activo = modos.cambiarMantenimiento(True, "  Volvemos pronto  ")
    assert activo.activo and activo.mensaje == "Volvemos pronto" and activo.desde

    otroTexto = modos.cambiarMantenimiento(True, "")
    assert otroTexto.desde == activo.desde
    assert otroTexto.mensaje == modos.MENSAJE_POR_DEFECTO

    # se lee del disco igual que se guardo
    assert modos.AlmacenModos(modos.almacen.ruta).leer() == otroTexto

    apagado = modos.cambiarMantenimiento(False)
    assert not apagado.activo and apagado.desde == ""


@pytest.mark.parametrize("activo, mensaje", [("si", None), (1, None), (True, 5), (True, "x" * (modos.MAX_CARACTERES_MENSAJE + 1))])
def test_cambiarMantenimiento_rechazaValoresNoValidos(activo, mensaje):
    with pytest.raises(modos.ErrorModo):
        modos.cambiarMantenimiento(activo, mensaje)


def test_archivoRotoDejaLaWebAbierta(tmp_path):
    ruta = tmp_path / "modos.json"
    ruta.write_text("{roto", encoding="utf-8")

    assert modos.AlmacenModos(ruta).leer().activo is False


def test_mantenimientoCierraLaWebAQuienNoEsAdmin(cliente, conPassword):
    modos.cambiarMantenimiento(True, "Cerrado por obras")

    pagina = cliente.get("/", environ_base=REMOTO)
    assert pagina.status_code == 503 and "Cerrado por obras" in pagina.get_data(as_text=True)
    assert pagina.headers["Retry-After"]

    api = cliente.get("/api/estado/sistema", environ_base=REMOTO)
    assert api.status_code == 503 and api.get_json()["error"] == "Cerrado por obras"

    # lo justo para entrar y desactivarlo, y el healthcheck de Docker
    assert cliente.get("/ajustes/acceso", environ_base=REMOTO).status_code == 200
    assert cliente.get("/healthz", environ_base=REMOTO).status_code in (200, 503)
    assert cliente.get("/healthz", environ_base=REMOTO).get_json() is not None
    assert cliente.get("/static/css/style.css", environ_base=REMOTO).status_code == 200


def test_mantenimientoNoAfectaAlAdministrador(cliente):
    modos.cambiarMantenimiento(True)

    portada = cliente.get("/", environ_base=LOCAL)
    assert portada.status_code == 200
    assert "pastillaMantenimiento" in portada.get_data(as_text=True)


def test_apiModosActivaYDesactiva(cliente, conPassword):
    respuesta = cliente.post("/api/ajustes/modos", json={"mantenimiento": {"activo": True, "mensaje": "Hoy no"}}, environ_base=REMOTO, auth=ADMIN)
    assert respuesta.status_code == 200 and respuesta.get_json()["mantenimiento"]["activo"] is True
    assert cliente.get("/", environ_base=REMOTO).status_code == 503

    cliente.post("/api/ajustes/modos", json={"mantenimiento": {"activo": False}}, environ_base=REMOTO, auth=ADMIN)
    assert cliente.get("/", environ_base=REMOTO).status_code == 200


def test_apiModosValidaYExigeAdmin(cliente, conPassword):
    assert cliente.post("/api/ajustes/modos", json={"mantenimiento": {"activo": "si"}}, environ_base=REMOTO, auth=ADMIN).status_code == 400
    assert cliente.post("/api/ajustes/modos", json={}, environ_base=REMOTO, auth=ADMIN).status_code == 400
    assert cliente.post("/api/ajustes/modos", json={"mantenimiento": {"activo": True}}, environ_base=REMOTO).status_code == 401
    assert modos.mantenimiento().activo is False


# --- rutas del panel Dev ----------------------------------------------------------


@pytest.mark.parametrize("metodo, ruta", [
    ("get", "/api/dev/logs"), ("post", "/api/dev/logs/limpiar"), ("get", "/api/dev/procesos"),
    ("post", "/api/dev/procesos/1/matar"), ("post", "/api/dev/streams/x/finalizar"), ("get", "/api/dev/sandbox"),
])
def test_rutasDevCerradasSinSesion(cliente, conPassword, metodo, ruta):
    assert getattr(cliente, metodo)(ruta, environ_base=REMOTO).status_code == 401


def test_todasLasRutasDevEstanProtegidas():
    from app import VISTAS_PROTEGIDAS

    rutasDev = {regla.endpoint for regla in app.url_map.iter_rules() if regla.endpoint.startswith("dev.")}
    assert rutasDev == set(VISTAS_DEV)
    assert rutasDev <= VISTAS_PROTEGIDAS


def test_apiLogsDevuelveLoEscrito(cliente):
    logging.getLogger("pruebas.api").warning("marca-unica-de-prueba")

    cuerpo = cliente.get("/api/dev/logs?texto=marca-unica", environ_base=LOCAL).get_json()
    assert [linea["mensaje"] for linea in cuerpo["lineas"]] == ["marca-unica-de-prueba"]

    siguiente = cliente.get(f"/api/dev/logs?desde={cuerpo['ultimoId']}&texto=marca-unica", environ_base=LOCAL).get_json()
    assert siguiente["lineas"] == []
    # un desde que no es un numero cuenta como 0 en vez de dar un error
    assert cliente.get("/api/dev/logs?desde=abc", environ_base=LOCAL).status_code == 200


def test_apiProcesosListaYMata(cliente, registro):
    with registro.seguimiento("dormir") as entrada:
        matados = []
        entrada.vincular(555, lambda: matados.append(True))

        cuerpo = cliente.get("/api/dev/procesos", environ_base=LOCAL).get_json()
        assert [proceso["herramienta"] for proceso in cuerpo["procesos"]] == ["dormir"]
        assert isinstance(cuerpo["streams"], list)

        assert cliente.post(f"/api/dev/procesos/{entrada.id}/matar", environ_base=LOCAL).status_code == 200
        assert matados == [True]

    assert cliente.post(f"/api/dev/procesos/{entrada.id}/matar", environ_base=LOCAL).status_code == 404
    assert cliente.post("/api/dev/streams/noExiste/finalizar", environ_base=LOCAL).status_code == 404


def test_apiSandbox(cliente):
    cuerpo = cliente.get("/api/dev/sandbox", environ_base=LOCAL).get_json()
    assert cuerpo["ajustes"]["memoriaMb"] == Config.sandboxMemoriaMb


def test_panelDevTienePestanasSoloParaElAdmin(cliente, conPassword):
    local = cliente.get("/", environ_base=REMOTO, auth=ADMIN).get_data(as_text=True)
    for pestana in ("pestanaDevErrores", "pestanaDevLogs", "pestanaDevProcesos", "pestanaDevSandbox"):
        assert pestana in local

    remoto = cliente.get("/", environ_base=REMOTO).get_data(as_text=True)
    assert "pestanaDevLogs" not in remoto and "pastillaMantenimiento" not in remoto


# --- ajustes booleanos del sandbox -------------------------------------------------


@pytest.mark.parametrize("valor, esperado", [(True, True), (False, False), ("true", True), ("off", False), (" Yes ", True)])
def test_validarBooleano(valor, esperado):
    assert ajustes_limites.validar(ajustes_limites.LIMITES_POR_CLAVE["exigirAislamiento"], valor) is esperado


@pytest.mark.parametrize("valor", ["quizas", 1, None, ""])
def test_validarBooleanoRechaza(valor):
    with pytest.raises(ajustes_limites.ErrorLimite):
        ajustes_limites.validar(ajustes_limites.LIMITES_POR_CLAVE["exigirAislamiento"], valor)


def test_guardarBooleanoSeAplicaYSePersiste(monkeypatch):
    monkeypatch.setattr(Config, "sandboxExigirAislamiento", True)

    ajustes_limites.guardarLimites({"exigirAislamiento": False})

    assert Config.sandboxExigirAislamiento is False
    assert ajustes_limites.almacen.leer()["sandbox"]["exigirAislamiento"] is False
    descrito = next(
        limite for grupo in ajustes_limites.describirLimites() for limite in grupo["limites"]
        if limite["clave"] == "exigirAislamiento"
    )
    assert descrito["tipo"] == ajustes_limites.TIPO_BOOLEANO and descrito["personalizado"] is True


def test_desactivarServidorForkLoPara(cliente, monkeypatch):
    monkeypatch.setattr(Config, "sandboxServidorFork", True)
    parados = []
    monkeypatch.setattr(sandbox, "detenerServidorFork", lambda: parados.append(True))

    respuesta = cliente.post("/api/ajustes/limites", json={"valores": {"servidorFork": False}}, environ_base=LOCAL)

    assert respuesta.status_code == 200
    assert Config.sandboxServidorFork is False and parados == [True]


def test_ajustesPintaLasCasillasYElMantenimiento(cliente):
    html = cliente.get("/ajustes", environ_base=LOCAL).get_data(as_text=True)

    assert 'type="checkbox" id="limite-exigirAislamiento"' in html
    assert 'id="formularioModos"' in html
