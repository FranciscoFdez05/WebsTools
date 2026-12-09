"""Tests de las metricas de la cabecera: lectura de /proc, IP publica, prueba de velocidad y rutas."""

import json

import httpx
import pytest

import estado_servidor
from app import app, limiter
from estado_servidor import ConsultorIpPublica, ErrorEstado, LectorSistema, PruebaVelocidad

STAT_ANTES = "cpu  100 0 100 700 100 0 0 0 0 0\ncpu0 1 2 3 4\n"
# +300 ocupado, +100 ocioso (idle + iowait): 75 % de uso
STAT_DESPUES = "cpu  250 0 250 750 150 0 0 0 0 0\ncpu0 1 2 3 4\n"
MEMINFO = "MemTotal:       16000000 kB\nMemFree:         1000000 kB\nMemAvailable:    4000000 kB\n"


class RelojFalso:
    """Reloj que solo avanza cuando el test lo pide (o en pasos fijos en cada lectura)."""

    def __init__(self, paso: float = 0.0) -> None:
        self.ahora = 1000.0
        self.paso = paso

    def __call__(self) -> float:
        self.ahora += self.paso
        return self.ahora


def _crearProc(tmp_path, stat=STAT_ANTES, meminfo=MEMINFO, uptime="93784.52 100.0\n"):
    proc = tmp_path / "proc"
    proc.mkdir(exist_ok=True)
    (proc / "stat").write_text(stat, encoding="ascii")
    (proc / "meminfo").write_text(meminfo, encoding="ascii")
    (proc / "uptime").write_text(uptime, encoding="ascii")
    return proc


def _fabrica(manejador):
    return lambda: httpx.Client(transport=httpx.MockTransport(manejador))


# --- LectorSistema ---------------------------------------------------------------------------


def test_metricasLeenRamDiscoYUptime(tmp_path):
    lector = LectorSistema(rutaProc=_crearProc(tmp_path), rutaDisco=tmp_path)

    metricas = lector.metricas()

    assert metricas["ramTotalBytes"] == 16000000 * 1024
    assert metricas["ramUsadaBytes"] == 12000000 * 1024
    assert metricas["ramPorcentaje"] == 75.0
    assert metricas["uptimeHostSegundos"] == 93784
    assert 0 <= metricas["discoPorcentaje"] <= 100
    assert metricas["uptimeAppSegundos"] >= 0


def test_cpuSeCalculaEntreDosLecturas(tmp_path, monkeypatch):
    proc = _crearProc(tmp_path)
    reloj = RelojFalso()
    lector = LectorSistema(rutaProc=proc, rutaDisco=tmp_path, reloj=reloj)
    # la primera lectura duerme y vuelve a leer: el fichero cambia en esa pausa
    monkeypatch.setattr(estado_servidor.time, "sleep", lambda _: (proc / "stat").write_text(STAT_DESPUES))

    assert lector.metricas()["cpuPorcentaje"] == 75.0


def test_cpuReutilizaLaLecturaAnteriorSinDormir(tmp_path, monkeypatch):
    proc = _crearProc(tmp_path)
    lector = LectorSistema(rutaProc=proc, rutaDisco=tmp_path, reloj=RelojFalso())
    monkeypatch.setattr(estado_servidor.time, "sleep", lambda _: None)
    lector.metricas()

    (proc / "stat").write_text(STAT_DESPUES)
    monkeypatch.setattr(estado_servidor.time, "sleep", lambda _: pytest.fail("no deberia esperar"))

    assert lector.metricas()["cpuPorcentaje"] == 75.0


def test_sinProcLosCamposLleganComoNone(tmp_path):
    lector = LectorSistema(rutaProc=tmp_path / "noExiste", rutaDisco=tmp_path)

    metricas = lector.metricas()

    assert metricas["cpuPorcentaje"] is None
    assert metricas["ramPorcentaje"] is None
    assert metricas["uptimeHostSegundos"] is None
    # el disco sale de shutil y existe en cualquier sistema
    assert metricas["discoTotalBytes"] > 0


def test_meminfoSinMemAvailableNoInventaDatos(tmp_path):
    proc = _crearProc(tmp_path, meminfo="MemTotal: 1000 kB\nMemFree: 10 kB\n")

    assert LectorSistema(rutaProc=proc, rutaDisco=tmp_path).metricas()["ramPorcentaje"] is None


def test_porcentajeCpuSinTiempoTranscurridoEsNone():
    assert estado_servidor._porcentajeCpu((100, 50), (100, 50)) is None


# --- ConsultorIpPublica ---------------------------------------------------------------------


def test_ipPublicaSeLeeDelTraceYSeCachea():
    llamadas = []

    def manejador(peticion):
        llamadas.append(peticion)
        return httpx.Response(200, text="fl=1\nip=203.0.113.7\nloc=ES\nwarp=off\n")

    reloj = RelojFalso()
    consultor = ConsultorIpPublica("https://trace.test/", 600, _fabrica(manejador), reloj)

    assert consultor.obtener() == {"ip": "203.0.113.7", "pais": "ES"}
    reloj.ahora += 599
    consultor.obtener()
    assert len(llamadas) == 1

    reloj.ahora += 2
    consultor.obtener()
    assert len(llamadas) == 2


def test_ipPublicaSinRedDevuelveNoneYReintentaAntes():
    llamadas = []

    def manejador(peticion):
        llamadas.append(peticion)
        raise httpx.ConnectError("sin red", request=peticion)

    reloj = RelojFalso()
    consultor = ConsultorIpPublica("https://trace.test/", 600, _fabrica(manejador), reloj)

    assert consultor.obtener() == {"ip": None, "pais": None}
    reloj.ahora += ConsultorIpPublica.SEGUNDOS_CACHE_FALLO + 1
    consultor.obtener()
    assert len(llamadas) == 2


def test_ipPublicaConErrorHttpDevuelveNone():
    consultor = ConsultorIpPublica("https://trace.test/", 600, _fabrica(lambda p: httpx.Response(500)))

    assert consultor.obtener()["ip"] is None


# --- PruebaVelocidad ------------------------------------------------------------------------


def _manejadorVelocidad(subidos):
    def manejador(peticion):
        if peticion.url.path == "/__down":
            return httpx.Response(200, content=bytes(int(peticion.url.params["bytes"])))
        subidos.append(len(peticion.read()))
        return httpx.Response(200)

    return manejador


def _prueba(tmp_path, manejador, reloj=None, **ajustes):
    opciones = {
        "urlBase": "https://speed.test/", "bytesBajada": 1_000_000, "bytesSubida": 500_000,
        "segundosMaximos": 100, "esperaSegundos": 60, **ajustes,
    }
    return PruebaVelocidad(
        rutaResultado=tmp_path / "estado" / "velocidad.json",
        fabricaCliente=_fabrica(manejador), reloj=reloj or RelojFalso(paso=0.01), **opciones,
    )


def test_pruebaMideYGuardaElResultado(tmp_path):
    subidos = []
    prueba = _prueba(tmp_path, _manejadorVelocidad(subidos))

    resultado = prueba.ejecutar()

    assert resultado["bajadaMbps"] > 0
    assert resultado["subidaMbps"] > 0
    assert resultado["latenciaMs"] == 10.0
    assert resultado["jitterMs"] == 0.0
    # la subida para al llegar al tope en trozos enteros
    assert subidos == [-(-500_000 // estado_servidor.TAMANO_TROZO_SUBIDA) * estado_servidor.TAMANO_TROZO_SUBIDA]
    assert prueba.ultimoResultado() == resultado
    assert json.loads((tmp_path / "estado" / "velocidad.json").read_text()) == resultado


def test_subidaCortaAlLlegarAlTiempoMaximo(tmp_path):
    subidos = []
    # cada lectura del reloj avanza 1 s: con 3 s de tope la subida no puede llegar al tope de bytes
    prueba = _prueba(tmp_path, _manejadorVelocidad(subidos), RelojFalso(paso=1.0),
                     bytesSubida=50_000_000, segundosMaximos=3)

    prueba.ejecutar()

    assert 0 < subidos[0] < 50_000_000


def test_segundaPruebaDemasiadoProntoDa429(tmp_path):
    reloj = RelojFalso(paso=0.01)
    prueba = _prueba(tmp_path, _manejadorVelocidad([]), reloj)
    prueba.ejecutar()

    with pytest.raises(ErrorEstado) as error:
        prueba.ejecutar()

    assert error.value.codigo == 429
    assert error.value.reintentarEn > 0
    reloj.ahora += 61
    prueba.ejecutar()


def test_pruebaEnCursoDa409(tmp_path):
    prueba = _prueba(tmp_path, _manejadorVelocidad([]))
    prueba._candado.acquire()
    try:
        with pytest.raises(ErrorEstado) as error:
            prueba.ejecutar()
    finally:
        prueba._candado.release()

    assert error.value.codigo == 409


def test_servicioCaidoDa502YCuentaParaLaEspera(tmp_path):
    def manejador(peticion):
        raise httpx.ConnectError("sin red", request=peticion)

    prueba = _prueba(tmp_path, manejador)

    with pytest.raises(ErrorEstado) as error:
        prueba.ejecutar()
    assert error.value.codigo == 502
    assert prueba.ultimoResultado() is None

    with pytest.raises(ErrorEstado) as error:
        prueba.ejecutar()
    assert error.value.codigo == 429


def test_resultadoCorruptoSeIgnora(tmp_path):
    prueba = _prueba(tmp_path, _manejadorVelocidad([]))
    prueba.rutaResultado.parent.mkdir(parents=True)
    prueba.rutaResultado.write_text("{no es json")

    assert prueba.ultimoResultado() is None


def test_jitterEsLaVariacionMediaEntreMuestras():
    assert estado_servidor._jitter([10.0, 14.0, 12.0]) == 3.0
    assert estado_servidor._jitter([10.0]) == 0.0


def test_mbpsSinTiempoEsCero():
    assert estado_servidor._mbps(1000, 0) == 0.0
    assert estado_servidor._mbps(1_250_000, 1) == 10.0


# --- rutas ----------------------------------------------------------------------------------


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def pruebaFalsa(tmp_path, monkeypatch):
    prueba = _prueba(tmp_path, _manejadorVelocidad([]))
    monkeypatch.setattr(estado_servidor, "pruebaVelocidad", prueba)
    return prueba


def test_rutaSistemaDevuelveMetricasEIp(cliente, monkeypatch, tmp_path):
    monkeypatch.setattr(estado_servidor, "lectorSistema", LectorSistema(_crearProc(tmp_path), tmp_path))
    consultor = ConsultorIpPublica("https://trace.test/", 600, _fabrica(lambda p: httpx.Response(200, text="ip=198.51.100.1")))
    monkeypatch.setattr(estado_servidor, "consultorIp", consultor)

    datos = cliente.get("/api/estado/sistema").get_json()

    assert datos["ramPorcentaje"] == 75.0
    assert datos["ipPublica"] == {"ip": "198.51.100.1", "pais": None}


def test_rutaSistemaNoGastaCupo(cliente, monkeypatch, tmp_path):
    monkeypatch.setattr(estado_servidor, "lectorSistema", LectorSistema(tmp_path / "noExiste", tmp_path))
    monkeypatch.setattr(estado_servidor, "consultorIp", ConsultorIpPublica("https://t/", 600, _fabrica(lambda p: httpx.Response(500))))

    codigos = {cliente.get("/api/estado/sistema").status_code for _ in range(40)}

    assert codigos == {200}


def test_rutaVelocidadSinResultadoPrevio(cliente, pruebaFalsa):
    assert cliente.get("/api/estado/velocidad").get_json() == {"resultado": None}


def test_rutaMedirVelocidadYRepetirDa429ConRetryAfter(cliente, pruebaFalsa):
    primera = cliente.post("/api/estado/velocidad")
    segunda = cliente.post("/api/estado/velocidad")

    assert primera.status_code == 200
    assert primera.get_json()["resultado"]["bajadaMbps"] > 0
    assert segunda.status_code == 429
    assert int(segunda.headers["Retry-After"]) > 0
    assert segunda.get_json()["codigo"] == 429
    assert cliente.get("/api/estado/velocidad").get_json()["resultado"] == primera.get_json()["resultado"]


def test_medirVelocidadDesdeOtraWebSeRechaza(cliente, pruebaFalsa):
    respuesta = cliente.post("/api/estado/velocidad", headers={"Sec-Fetch-Site": "cross-site"})

    assert respuesta.status_code == 403


def test_cabeceraIncluyeLasMetricas(cliente):
    html = cliente.get("/").get_data(as_text=True)

    assert 'id="estadoVelocidad"' in html
    assert "js/estado-cabecera.js" in html
