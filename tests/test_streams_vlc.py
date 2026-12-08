"""Tests del gestor de streams para VLC y de sus rutas."""

import importlib
import io
import subprocess
import urllib.parse

import pytest

from app import app, limiter
from categories.utilidades import logic, streams_vlc

# las clases se leen siempre como streams_vlc.X: test_catalogo recarga el modulo y una clase
# importada aqui con "from ... import" quedaria desfasada respecto a la que usa el gestor

FORMATOS_SEPARADOS = [
    {"url": "https://cdn.example.com/video.mp4", "http_headers": {"User-Agent": "UA"}},
    {"url": "https://cdn.example.com/audio.m4a"},
]


class _ProcesoSimulado:
    """Imita lo que usa el gestor de subprocess.Popen: stdout, kill y wait."""

    def __init__(self, comando, stdout=None, stderr=None, contenido=b"datos-del-video"):
        self.comando = comando
        self.stdout = io.BytesIO(contenido)
        self.matado = False

    def kill(self):
        self.matado = True

    def wait(self, timeout=None):
        return 0


@pytest.fixture
def ffmpegInstalado(monkeypatch):
    monkeypatch.setattr(streams_vlc.shutil, "which", lambda nombre: "/usr/bin/ffmpeg")


@pytest.fixture
def gestor(ffmpegInstalado):
    return streams_vlc.GestorStreamsVlc(2, lanzarProceso=_ProcesoSimulado)


# --- comando de ffmpeg -------------------------------------------------------

def test_comandoFfmpeg_une_pistas_sin_recodificar():
    comando = streams_vlc.comandoFfmpeg(FORMATOS_SEPARADOS)
    assert comando[0] == "ffmpeg"
    assert comando[-5:] == ["-c", "copy", "-f", "matroska", "pipe:1"]
    entradas = [comando[i + 1] for i, arg in enumerate(comando) if arg == "-i"]
    assert entradas == ["https://cdn.example.com/video.mp4", "https://cdn.example.com/audio.m4a"]


def test_comandoFfmpeg_cabeceras_solo_en_la_pista_que_las_tiene():
    comando = streams_vlc.comandoFfmpeg(FORMATOS_SEPARADOS)
    assert comando.count("-headers") == 1
    assert comando[comando.index("-headers") + 1] == "User-Agent: UA\r\n"
    # -headers afecta a la entrada siguiente: debe ir antes del -i del video
    assert comando.index("-headers") < comando.index("https://cdn.example.com/video.mp4")


def test_comandoFfmpeg_restringe_protocolos_en_cada_entrada():
    comando = streams_vlc.comandoFfmpeg(FORMATOS_SEPARADOS)
    assert comando.count("-protocol_whitelist") == 2
    assert "file" not in streams_vlc.PROTOCOLOS_PERMITIDOS_FFMPEG


# --- gestor --------------------------------------------------------------------

def test_iniciar_registra_y_listar_resume(gestor):
    stream = gestor.iniciar("Titulo", "720p", "192.168.1.10", FORMATOS_SEPARADOS)
    listado = gestor.listar()
    assert [s["id"] for s in listado] == [stream.id]
    assert listado[0]["titulo"] == "Titulo"
    assert listado[0]["ipCliente"] == "192.168.1.10"
    assert "proceso" not in listado[0]


def test_iniciar_respeta_el_limite(gestor):
    gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    gestor.iniciar("b", "mejor", "ip", FORMATOS_SEPARADOS)
    with pytest.raises(streams_vlc.LimiteStreamsError):
        gestor.iniciar("c", "mejor", "ip", FORMATOS_SEPARADOS)


def test_finalizar_libera_hueco_y_mata_ffmpeg(gestor):
    primero = gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    gestor.iniciar("b", "mejor", "ip", FORMATOS_SEPARADOS)
    assert gestor.finalizar(primero.id) is True
    assert primero.proceso.matado is True
    gestor.iniciar("c", "mejor", "ip", FORMATOS_SEPARADOS)
    assert len(gestor.listar()) == 2


def test_finalizar_es_idempotente(gestor):
    stream = gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    assert gestor.finalizar(stream.id) is True
    assert gestor.finalizar(stream.id) is False
    assert gestor.finalizar("no-existe") is False


def test_leer_devuelve_la_salida_y_cuenta_bytes(gestor):
    stream = gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    assert b"".join(gestor.leer(stream)) == b"datos-del-video"
    assert stream.bytesEnviados == len(b"datos-del-video")
    assert stream.proceso.stdout.closed
    assert gestor.listar() == []


def test_leer_cortado_a_medias_libera_el_stream(gestor):
    stream = gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    salida = gestor.leer(stream)
    next(salida)
    # lo que hace un servidor WSGI cuando el cliente se desconecta
    salida.close()
    assert stream.proceso.matado is True
    assert gestor.listar() == []


def test_iniciar_sin_ffmpeg(monkeypatch):
    monkeypatch.setattr(streams_vlc.shutil, "which", lambda nombre: None)
    with pytest.raises(ValueError):
        streams_vlc.GestorStreamsVlc(2, lanzarProceso=_ProcesoSimulado).iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)


def test_iniciar_si_ffmpeg_no_arranca(ffmpegInstalado):
    def fallar(*args, **kwargs):
        raise OSError("sin permisos")

    gestor = streams_vlc.GestorStreamsVlc(2, lanzarProceso=fallar)
    with pytest.raises(ValueError):
        gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    assert gestor.listar() == []


def test_recargar_el_modulo_conserva_los_streams(monkeypatch, ffmpegInstalado):
    original = streams_vlc.gestorStreamsVlc
    monkeypatch.setattr(original, "_lanzarProceso", _ProcesoSimulado)
    stream = original.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    try:
        importlib.reload(streams_vlc)
        assert streams_vlc.gestorStreamsVlc is not original
        assert [s["id"] for s in streams_vlc.gestorStreamsVlc.listar()] == [stream.id]
    finally:
        streams_vlc.gestorStreamsVlc.finalizar(stream.id)
    assert original.listar() == []


def test_iniciar_lanza_ffmpeg_sin_shell(gestor):
    llamadas = []

    def capturar(comando, **kwargs):
        llamadas.append((comando, kwargs))
        return _ProcesoSimulado(comando)

    gestor._lanzarProceso = capturar
    gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    comando, kwargs = llamadas[0]
    assert isinstance(comando, list)
    assert "shell" not in kwargs
    assert kwargs["stdout"] is subprocess.PIPE


# --- rutas ---------------------------------------------------------------------

@pytest.fixture
def cliente(monkeypatch, gestor):
    monkeypatch.setattr(streams_vlc, "gestorStreamsVlc", gestor)
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture
def videoSimulado(monkeypatch):
    monkeypatch.setattr(logic, "extraerInfoVideo", lambda url, calidad: {
        "title": "Video de prueba",
        "requested_formats": FORMATOS_SEPARADOS,
    })


def test_api_url_directa_devuelve_urlVlc(cliente, monkeypatch):
    monkeypatch.setattr(logic, "obtenerUrlDirecta", lambda url, calidad: {"calidad": "720p", "titulo": "t"})
    # con & y = en la URL del video: deben ir codificados para no partir la consulta
    urlVideo = "https://www.youtube.com/watch?v=abc&t=10"
    datos = cliente.post("/utilidades/api/url-directa-video", json={"url": urlVideo, "calidad": "720p"}).get_json()
    partes = urllib.parse.urlsplit(datos["urlVlc"])
    assert partes.path == "/utilidades/vlc"
    assert urllib.parse.parse_qs(partes.query) == {"url": [urlVideo], "calidad": ["720p"]}


def test_stream_vlc_emite_y_se_libera_al_cerrar(cliente, gestor, videoSimulado):
    respuesta = cliente.get("/utilidades/vlc?url=https://youtu.be/abc&calidad=720p")
    assert respuesta.status_code == 200
    assert respuesta.mimetype == "video/x-matroska"
    assert respuesta.get_data() == b"datos-del-video"
    respuesta.close()
    assert gestor.listar() == []


def test_stream_vlc_dominio_no_permitido(cliente):
    respuesta = cliente.get("/utilidades/vlc?url=https://ejemplo-no-permitido.com/video")
    assert respuesta.status_code == 400


def test_stream_vlc_limite_alcanzado(cliente, gestor, videoSimulado):
    gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    gestor.iniciar("b", "mejor", "ip", FORMATOS_SEPARADOS)
    respuesta = cliente.get("/utilidades/vlc?url=https://youtu.be/abc")
    assert respuesta.status_code == 503
    assert "Finaliza" in respuesta.get_data(as_text=True)


def test_listar_y_finalizar_desde_el_panel(cliente, gestor):
    stream = gestor.iniciar("a", "mejor", "ip", FORMATOS_SEPARADOS)
    datos = cliente.get("/utilidades/streams-vlc").get_json()
    assert datos["maxStreams"] == 2
    assert [s["id"] for s in datos["streams"]] == [stream.id]

    assert cliente.post(f"/utilidades/api/streams-vlc/{stream.id}/finalizar").status_code == 200
    assert cliente.post(f"/utilidades/api/streams-vlc/{stream.id}/finalizar").status_code == 404
    assert cliente.get("/utilidades/streams-vlc").get_json()["streams"] == []


def test_pagina_carga_el_panel_de_streams(cliente):
    html = cliente.get("/utilidades/url-directa-video").get_data(as_text=True)
    assert "panelStreamsVlc" in html
    assert "js/url-directa-video.js" in html
