"""Tests de las protecciones de despliegue: Host permitido, CSRF, cabeceras, Ajustes y streams.

Cubren SEC-06, SEC-08, SEC-09 y SEC-10 de la auditoria de seguridad, y el script que genera
la contrasena de Ajustes (tools/password_ajustes.py).
"""
import base64
import importlib.util
from pathlib import Path

import pytest

import app as modApp
from app import app, limiter
from categories.utilidades import logic as logicUtilidades
from categories.utilidades import streams_vlc
from config import Config

RAIZ = Path(__file__).resolve().parent.parent


def _cargarPasswordAjustes():
    """Importa tools/password_ajustes.py, que no es un paquete."""
    especificacion = importlib.util.spec_from_file_location("password_ajustes", RAIZ / "tools" / "password_ajustes.py")
    modulo = importlib.util.module_from_spec(especificacion)
    especificacion.loader.exec_module(modulo)
    return modulo


passwordAjustes = _cargarPasswordAjustes()


@pytest.fixture
def cliente():
    """Cliente de pruebas con el limitador reiniciado."""
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _basic(password: str) -> dict:
    return {"Authorization": "Basic " + base64.b64encode(f"admin:{password}".encode()).decode()}


# --- SEC-09: cabecera Host ------------------------------------------------------------------

@pytest.mark.parametrize("host", ["localhost", "localhost:8580", "127.0.0.1:8580", "192.168.1.50", "[::1]:8580", "webtools:8580"])
def test_sec09_hostsPermitidos(cliente, host):
    assert cliente.get("/healthz", headers={"Host": host}).status_code == 200


def test_sec09_dominioAjenoRechazado(cliente):
    respuesta = cliente.get("/", headers={"Host": "atacante.example.com"})
    assert respuesta.status_code == 400
    assert "hostsPermitidos" in respuesta.get_data(as_text=True)


def test_sec09_dominioAjenoEnApiDevuelveJson(cliente):
    respuesta = cliente.post("/texto/api/codificar", json={"texto": "a", "formato": "base64"}, headers={"Host": "rebind.example.com"})
    assert respuesta.status_code == 400
    assert "hostsPermitidos" in respuesta.get_json()["error"]


def test_sec09_hostConfiguradoPermitido(cliente, monkeypatch):
    monkeypatch.setattr(Config, "hostsPermitidos", frozenset({"servidor.casa.lan"}))
    assert cliente.get("/healthz", headers={"Host": "servidor.casa.lan:8580"}).status_code == 200


def test_sec09_nombreDelCertificadoPermitido(cliente, monkeypatch):
    monkeypatch.setattr(modApp, "leerEstado", lambda: {"nombres": ["*.casa.lan"]})
    assert cliente.get("/healthz", headers={"Host": "nas.casa.lan"}).status_code == 200


# --- SEC-06: CSRF en las rutas que cambian algo ---------------------------------------------

def test_sec06_postCrossSiteRechazado(cliente):
    respuesta = cliente.post(
        "/texto/api/codificar", json={"texto": "a", "formato": "base64"}, headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert respuesta.status_code == 403


def test_sec06_origenDistintoRechazado(cliente):
    respuesta = cliente.post(
        "/texto/api/codificar", json={"texto": "a", "formato": "base64"}, headers={"Origin": "http://atacante.example.com"},
    )
    assert respuesta.status_code == 403


@pytest.mark.parametrize("cabeceras", [
    {"Sec-Fetch-Site": "same-origin"},
    {"Origin": "http://localhost"},
    {"Origin": "https://localhost:8543"},
    {},
])
def test_sec06_mismoOrigenOClienteSinNavegadorPermitido(cliente, cabeceras):
    respuesta = cliente.post("/texto/api/codificar", json={"texto": "a", "formato": "base64"}, headers=cabeceras)
    assert respuesta.status_code == 200


def test_sec06_getCrossSiteNoSeBloquea(cliente):
    assert cliente.get("/api/ajustes/version", headers={"Sec-Fetch-Site": "cross-site"}).status_code != 403


# --- SEC-06: Ajustes sin contrasena solo desde la propia maquina ----------------------------

def test_sec06_ajustesSinPasswordDesdeLaRedRechazado(cliente, monkeypatch):
    # ya no es un 403 seco: lleva a crear la contrasena, que exige el codigo del log
    monkeypatch.setattr(Config, "ajustesPassword", "")
    respuesta = cliente.get("/ajustes", environ_base={"REMOTE_ADDR": "192.168.1.20"})
    assert respuesta.status_code == 302
    assert "/ajustes/acceso" in respuesta.headers["Location"]


def test_sec06_apiAjustesSinPasswordDesdeLaRedDevuelveJson(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "")
    respuesta = cliente.post("/api/ajustes/actualizar-app-completa", environ_base={"REMOTE_ADDR": "192.168.1.20"})
    assert respuesta.status_code == 403
    assert "AJUSTES_PASSWORD" in respuesta.get_json()["error"]


def test_sec06_ajustesSinPasswordDesdeLocalhostPermitido(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "")
    assert cliente.get("/ajustes", environ_base={"REMOTE_ADDR": "127.0.0.1"}).status_code == 200


def test_sec06_ajustesConPasswordDesdeLaRed(cliente, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    remoto = {"REMOTE_ADDR": "192.168.1.20"}
    assert cliente.get("/ajustes", environ_base=remoto).status_code == 302
    assert cliente.get("/ajustes", environ_base=remoto, headers=_basic("secreta")).status_code == 200


# --- SEC-10: cabeceras de seguridad ---------------------------------------------------------

def test_sec10_cabecerasDeSeguridad(cliente):
    cabeceras = cliente.get("/").headers
    assert "default-src 'self'" in cabeceras["Content-Security-Policy"]
    assert "frame-ancestors 'none'" in cabeceras["Content-Security-Policy"]
    assert cabeceras["X-Content-Type-Options"] == "nosniff"
    assert cabeceras["X-Frame-Options"] == "DENY"
    assert cabeceras["Referrer-Policy"] == "no-referrer"


def test_sec10_plantillasSinScriptsNiEstilosInline():
    # la CSP no permite 'unsafe-inline': un <script> o style= en una plantilla dejaria de funcionar
    for plantilla in (RAIZ / "templates").glob("*.html"):
        contenido = plantilla.read_text(encoding="utf-8")
        assert "<script>" not in contenido, plantilla.name
        assert 'style="' not in contenido, plantilla.name


# --- SEC-08: streams de VLC -----------------------------------------------------------------

class _ProcesoSimulado:
    """Proceso de ffmpeg falso: no emite nada y termina al instante."""

    def __init__(self, *argumentos, **claves):
        self.stdout = None

    def kill(self):
        pass

    def wait(self, timeout=None):
        return 0


@pytest.fixture
def gestor(monkeypatch):
    """Gestor de streams con ffmpeg simulado, sustituyendo al del modulo."""
    monkeypatch.setattr(streams_vlc.shutil, "which", lambda nombre: "/usr/bin/ffmpeg")
    gestorPrueba = streams_vlc.GestorStreamsVlc(2, lanzarProceso=_ProcesoSimulado)
    monkeypatch.setattr(streams_vlc, "gestorStreamsVlc", gestorPrueba)
    return gestorPrueba


def test_sec08_listadoNoPublicaIps(cliente, gestor):
    gestor.iniciar("ajeno", "mejor", "192.168.1.77", [{"url": "https://cdn/v.mp4"}])
    gestor.iniciar("propio", "mejor", "127.0.0.1", [{"url": "https://cdn/v.mp4"}])
    streams = cliente.get("/descargas/streams-vlc").get_json()["streams"]
    assert all("ipCliente" not in stream for stream in streams)
    assert {stream["titulo"]: stream["propio"] for stream in streams} == {"ajeno": False, "propio": True}


def test_sec08_noSePuedeFinalizarElStreamDeOtroEquipo(cliente, gestor, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "")
    stream = gestor.iniciar("ajeno", "mejor", "192.168.1.77", [{"url": "https://cdn/v.mp4"}])
    respuesta = cliente.post(f"/descargas/api/streams-vlc/{stream.id}/finalizar", environ_base={"REMOTE_ADDR": "192.168.1.20"})
    assert respuesta.status_code == 403
    assert gestor.ipDe(stream.id) == "192.168.1.77"


def test_sec08_elPropioEquipoFinalizaSuStream(cliente, gestor):
    stream = gestor.iniciar("propio", "mejor", "192.168.1.20", [{"url": "https://cdn/v.mp4"}])
    respuesta = cliente.post(f"/descargas/api/streams-vlc/{stream.id}/finalizar", environ_base={"REMOTE_ADDR": "192.168.1.20"})
    assert respuesta.status_code == 200


def test_sec08_conPasswordDeAjustesSeFinalizaCualquiera(cliente, gestor, monkeypatch):
    monkeypatch.setattr(Config, "ajustesPassword", "secreta")
    stream = gestor.iniciar("ajeno", "mejor", "192.168.1.77", [{"url": "https://cdn/v.mp4"}])
    respuesta = cliente.post(
        f"/descargas/api/streams-vlc/{stream.id}/finalizar", environ_base={"REMOTE_ADDR": "192.168.1.20"}, headers=_basic("secreta"),
    )
    assert respuesta.status_code == 200


def test_sec08_conCupoLlenoNoSeExtraeElVideo(cliente, gestor, monkeypatch):
    llamadas = []
    monkeypatch.setattr(logicUtilidades, "extraerInfoVideo", lambda *argumentos, **claves: llamadas.append(argumentos))
    gestor.iniciar("a", "mejor", "ip", [{"url": "https://cdn/v.mp4"}])
    gestor.iniciar("b", "mejor", "ip", [{"url": "https://cdn/v.mp4"}])
    respuesta = cliente.get("/descargas/vlc?url=https://youtu.be/abc")
    assert respuesta.status_code == 503
    assert llamadas == []


# --- tools/password_ajustes.py --------------------------------------------------------------

def test_passwordAjustes_generaSiFalta(tmp_path):
    (tmp_path / ".env").write_text("SECRET_KEY=x\nAJUSTES_PASSWORD=\n", encoding="utf-8")
    password = passwordAjustes.asegurarPassword(tmp_path)
    assert len(password) >= 16
    assert f"AJUSTES_PASSWORD={password}" in (tmp_path / ".env").read_text(encoding="utf-8")
    assert "SECRET_KEY=x" in (tmp_path / ".env").read_text(encoding="utf-8")


def test_passwordAjustes_anadeLaLineaSiNoExiste(tmp_path):
    (tmp_path / ".env").write_text("SECRET_KEY=x\n", encoding="utf-8")
    password = passwordAjustes.asegurarPassword(tmp_path)
    assert (tmp_path / ".env").read_text(encoding="utf-8").splitlines() == ["SECRET_KEY=x", f"AJUSTES_PASSWORD={password}"]


def test_passwordAjustes_respetaLaExistente(tmp_path):
    (tmp_path / ".env").write_text("AJUSTES_PASSWORD=mia\n", encoding="utf-8")
    assert passwordAjustes.asegurarPassword(tmp_path) == ""
    assert (tmp_path / ".env").read_text(encoding="utf-8") == "AJUSTES_PASSWORD=mia\n"


def test_passwordAjustes_respetaLaDeConfigIni(tmp_path):
    (tmp_path / ".env").write_text("AJUSTES_PASSWORD=\n", encoding="utf-8")
    (tmp_path / "config.ini").write_text("[app]\najustesPassword = deConfig\n", encoding="utf-8")
    assert passwordAjustes.asegurarPassword(tmp_path) == ""


def test_passwordAjustes_sinEnvNoHaceNada(tmp_path):
    assert passwordAjustes.asegurarPassword(tmp_path) == ""
    assert not (tmp_path / ".env").exists()
