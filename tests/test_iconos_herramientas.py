"""Tests de los iconos SVG de herramienta: generador y uso en las plantillas."""

import xml.etree.ElementTree as ElementTree
from pathlib import Path

import pytest

from app import app, limiter
from catalogo import obtenerHerramientas
from tools.generar_iconos_herramientas import (
    GLIFO_POR_DEFECTO,
    NOMBRE_DEFECTO,
    SALIDA_POR_DEFECTO,
    GlifoInvalido,
    construirIconoSvg,
    generarIconos,
    rutaIcono,
)

HERRAMIENTAS = obtenerHerramientas()
GLIFO_CIRCULO = '<circle cx="12" cy="12" r="5"/>'


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _idHerramienta(herramienta: dict) -> str:
    return f"{herramienta['categoriaSlug']}/{herramienta['slug']}"


def test_construirIconoSvgDevuelveDocumentoBienFormadoConElGlifo():
    svg = construirIconoSvg(GLIFO_CIRCULO)

    raiz = ElementTree.fromstring(svg)
    assert raiz.get("viewBox") == "0 0 64 64"
    # el glifo va dos veces: la sombra y el trazo blanco
    assert svg.count(GLIFO_CIRCULO) == 2


@pytest.mark.parametrize("glifo", ['<path d="M0 0"', "", "texto suelto"])
def test_construirIconoSvgRechazaGlifosInvalidos(glifo):
    with pytest.raises(GlifoInvalido):
        construirIconoSvg(glifo)


def test_generarIconosEscribeCadaHerramientaYElDefecto(tmp_path):
    herramientas = [
        {"categoriaSlug": "redes", "slug": "con-icono", "icono": GLIFO_CIRCULO},
        {"categoriaSlug": "texto", "slug": "sin-icono", "icono": ""},
    ]

    escritos = generarIconos(herramientas, tmp_path)

    assert escritos == 3
    assert (tmp_path / NOMBRE_DEFECTO).is_file()
    assert GLIFO_CIRCULO in rutaIcono(tmp_path, "redes", "con-icono").read_text(encoding="utf-8")
    assert GLIFO_POR_DEFECTO in rutaIcono(tmp_path, "texto", "sin-icono").read_text(encoding="utf-8")


def test_generarIconosNoReescribeLoQueNoCambia(tmp_path):
    herramientas = [{"categoriaSlug": "redes", "slug": "a", "icono": GLIFO_CIRCULO}]
    generarIconos(herramientas, tmp_path)
    marca = rutaIcono(tmp_path, "redes", "a").stat().st_mtime_ns

    assert generarIconos(herramientas, tmp_path) == 0
    assert rutaIcono(tmp_path, "redes", "a").stat().st_mtime_ns == marca


def test_generarIconosIndicaLaHerramientaConIconoInvalido(tmp_path):
    herramientas = [{"categoriaSlug": "osint", "slug": "rota", "icono": "<path"}]

    with pytest.raises(GlifoInvalido, match="osint/rota"):
        generarIconos(herramientas, tmp_path)


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_iconoGeneradoEstaAlDiaConElTools(herramienta):
    # si falla, se ha cambiado un icono en el TOOLS sin volver a lanzar el generador
    ruta = rutaIcono(SALIDA_POR_DEFECTO, herramienta["categoriaSlug"], herramienta["slug"])

    assert ruta.is_file()
    assert ruta.read_text(encoding="utf-8") == construirIconoSvg(herramienta["icono"] or GLIFO_POR_DEFECTO)


def test_paginaCategoriaUsaLosArchivosDeIcono(cliente):
    html = cliente.get("/archivos/").get_data(as_text=True)

    for herramienta in (h for h in HERRAMIENTAS if h["categoriaSlug"] == "archivos"):
        assert f"/static/img/herramientas/archivos/{herramienta['slug']}.svg?v=" in html


def test_paginaHerramientaUsaSuArchivoDeIcono(cliente):
    html = cliente.get("/archivos/verificar-hash").get_data(as_text=True)

    assert "/static/img/herramientas/archivos/verificar-hash.svg?v=" in html


def test_herramientaSinIconoGeneradoCaeAlDefecto(cliente, monkeypatch):
    from categories.redes import routes

    monkeypatch.setitem(routes.TOOLS, "sin-generar", {"nombre": "Sin Generar", "descripcion": "Nueva", "campos": []})
    html = cliente.get("/redes/").get_data(as_text=True)

    assert f"/static/img/herramientas/{NOMBRE_DEFECTO}?v=" in html
    assert not Path(app.static_folder, "img", "herramientas", "redes", "sin-generar.svg").exists()
