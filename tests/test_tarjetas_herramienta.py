"""Tests de las tarjetas de herramienta: datos de presentacion de cada TOOLS y su pintado."""

import xml.etree.ElementTree as ElementTree

import pytest

from app import app, limiter
from catalogo import CATEGORIAS, obtenerHerramientas

HERRAMIENTAS = obtenerHerramientas()
SVG_NS = "http://www.w3.org/2000/svg"


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


def _idHerramienta(herramienta: dict) -> str:
    return f"{herramienta['categoriaSlug']}/{herramienta['slug']}"


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_cadaHerramientaTieneDetalleYCasosDeUso(herramienta):
    assert len(herramienta["detalle"]) > len(herramienta["descripcion"]) // 2
    assert len(herramienta["casosUso"]) >= 2
    assert all(isinstance(caso, str) and caso.strip() for caso in herramienta["casosUso"])


@pytest.mark.parametrize("herramienta", HERRAMIENTAS, ids=_idHerramienta)
def test_cadaIconoEsSvgBienFormado(herramienta):
    # se pinta con |safe dentro de un <svg>: un fragmento mal cerrado romperia la pagina entera
    raiz = ElementTree.fromstring(f'<svg xmlns="{SVG_NS}">{herramienta["icono"]}</svg>')

    assert len(raiz) > 0
    etiquetasPermitidas = {f"{{{SVG_NS}}}{nombre}" for nombre in ("path", "circle", "rect", "ellipse", "g")}
    assert {elemento.tag for elemento in raiz.iter()} - {f"{{{SVG_NS}}}svg"} <= etiquetasPermitidas


def test_cadaIconoEsUnico():
    iconos = [herramienta["icono"] for herramienta in HERRAMIENTAS]

    assert len(set(iconos)) == len(iconos)


@pytest.mark.parametrize("categoria", CATEGORIAS, ids=lambda categoria: categoria["slug"])
def test_paginaCategoriaPintaIconoYDetalle(cliente, categoria):
    respuesta = cliente.get(f"/{categoria['slug']}/")
    html = respuesta.get_data(as_text=True)
    total = sum(1 for herramienta in HERRAMIENTAS if herramienta["categoriaSlug"] == categoria["slug"])

    assert respuesta.status_code == 200
    assert html.count('class="iconoHerramienta"') == total
    assert html.count('class="detalleHerramienta"') == total
    assert "js/tarjetas.js" in html


def test_buscadorPortadaPintaLaMismaTarjeta(cliente):
    html = cliente.get("/").get_data(as_text=True)

    assert html.count('class="iconoHerramienta"') == len(HERRAMIENTAS)
    assert html.count('class="tituloCasosUso"') == len(HERRAMIENTAS)
    assert "js/tarjetas.js" in html


def test_herramientaSinDatosDePresentacionUsaValoresPorDefecto(cliente, monkeypatch):
    from categories.redes import routes

    monkeypatch.setitem(routes.TOOLS, "sin-icono", {"nombre": "Sin Icono", "descripcion": "Solo descripcion corta", "campos": []})
    html = cliente.get("/redes/").get_data(as_text=True)

    assert "Sin Icono" in html
    assert html.count('class="iconoHerramienta"') == len(routes.TOOLS)
    # sin detalle, el bloque expandido repite la descripcion corta en lugar de quedar vacio
    assert '<p class="descripcionCorta">Solo descripcion corta</p>' in html
    assert '<div class="detalleHerramienta">\n        <p>Solo descripcion corta</p>' in html.replace("\r\n", "\n")
