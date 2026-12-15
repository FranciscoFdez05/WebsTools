"""Tests de la categoria Descargas y de las redirecciones desde sus URLs antiguas en Utilidades."""

import urllib.parse

import pytest

from app import app, limiter
from catalogo import CATEGORIAS, obtenerHerramientas
from categories.descargas import logic as logicDescargas
from categories.utilidades import logic as logicUtilidades
from categories.utilidades.routes import HERRAMIENTAS_MOVIDAS_A_DESCARGAS

HERRAMIENTAS_DESCARGAS = {"descargador-video", "url-directa-video", "internet-downloader", "descargador-paginas-web"}
# nacidas ya en Descargas, no movidas desde Utilidades
HERRAMIENTAS_PROPIAS_DESCARGAS = {"compartir-qr"}


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _slugsDeCategoria(categoriaSlug: str) -> set[str]:
    return {h["slug"] for h in obtenerHerramientas() if h["categoriaSlug"] == categoriaSlug}


def test_categoriaDescargasRegistrada():
    assert any(categoria["slug"] == "descargas" for categoria in CATEGORIAS)
    # la pantalla principal reparte las categorias en 4 columnas: con 8 la rejilla queda cerrada
    assert len(CATEGORIAS) == 8


def test_herramientasMovidasSoloEstanEnDescargas():
    assert _slugsDeCategoria("descargas") == HERRAMIENTAS_DESCARGAS | HERRAMIENTAS_PROPIAS_DESCARGAS
    assert not _slugsDeCategoria("utilidades") & HERRAMIENTAS_DESCARGAS
    assert HERRAMIENTAS_MOVIDAS_A_DESCARGAS == HERRAMIENTAS_DESCARGAS


def test_paginaDeLaCategoria(cliente):
    respuesta = cliente.get("/descargas/")
    assert respuesta.status_code == 200
    html = respuesta.get_data(as_text=True)
    assert all(f"/descargas/{slug}" in html for slug in HERRAMIENTAS_DESCARGAS)


def test_herramientaInexistenteDa404(cliente):
    assert cliente.get("/descargas/no-existe").status_code == 404


@pytest.mark.parametrize("slug", sorted(HERRAMIENTAS_DESCARGAS))
def test_urlAntiguaRedirigeADescargas(cliente, slug):
    respuesta = cliente.get(f"/utilidades/{slug}")
    assert respuesta.status_code == 301
    assert urllib.parse.urlsplit(respuesta.headers["Location"]).path == f"/descargas/{slug}"


def test_urlVlcAntiguaConservaLaConsulta(cliente):
    urlVideo = "https://www.youtube.com/watch?v=abc&t=10"
    consulta = urllib.parse.urlencode({"url": urlVideo, "calidad": "720p"})
    respuesta = cliente.get(f"/utilidades/vlc?{consulta}")

    assert respuesta.status_code == 301
    destino = urllib.parse.urlsplit(respuesta.headers["Location"])
    assert destino.path == "/descargas/vlc"
    assert urllib.parse.parse_qs(destino.query) == {"url": [urlVideo], "calidad": ["720p"]}


def test_herramientaDeUtilidadesNoSeRedirige(cliente):
    assert cliente.get("/utilidades/qr-generator").status_code == 200


def test_apiDescargaValidaLaUrl(cliente):
    respuesta = cliente.post("/descargas/api/internet-downloader", json={"url": "http://127.0.0.1/"})
    assert respuesta.status_code == 400
    assert "error" in respuesta.get_json()


def test_fachadaDelegaEnElMomentoDeLaLlamada(monkeypatch):
    # un monkeypatch o una recarga de utilidades.logic tiene que verse desde Descargas
    monkeypatch.setattr(logicUtilidades, "obtenerUrlDirecta", lambda url, calidad: {"calidad": calidad, "titulo": url})
    assert logicDescargas.obtenerUrlDirecta("u", "720p") == {"calidad": "720p", "titulo": "u"}
