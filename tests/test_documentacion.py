"""Tests de la documentacion: que cubra todas las herramientas y que se pinte bien y escapada."""

import os
from pathlib import Path

import pytest

import documentacion
from app import app, limiter
from catalogo import CATEGORIAS, herramientasDeCategoria

ANCLAS_CATALOGO = {
    categoria["slug"]: [f"{categoria['slug']}-{slug}" for slug in herramientasDeCategoria(categoria)]
    for categoria in CATEGORIAS
}


def _urlDePrueba(ruta: str) -> str:
    return f"/static/{ruta}"


@pytest.fixture
def cliente():
    with app.app_context():
        limiter.reset()
    return app.test_client()


@pytest.fixture(scope="module")
def categorias():
    return documentacion.interpretar(documentacion.RUTA_DOCUMENTACION.read_text(encoding="utf-8"), _urlDePrueba)


def test_documentaTodasLasHerramientasEnElOrdenDelCatalogo(categorias):
    documentadas = {categoria.ancla: [seccion.ancla for seccion in categoria.herramientas] for categoria in categorias}

    assert list(documentadas) == list(ANCLAS_CATALOGO)
    assert documentadas == ANCLAS_CATALOGO


def test_cadaHerramientaTieneEjemploCasosDeUsoYCaptura(categorias):
    for categoria in categorias:
        for seccion in categoria.herramientas:
            slug = seccion.ancla.removeprefix(f"{categoria.ancla}-")
            captura = f"img/documentacion/{categoria.ancla}/{slug}.webp"
            assert "<h4>Ejemplo</h4>" in seccion.html, seccion.ancla
            assert "<h4>Casos de uso</h4>\n<ul>" in seccion.html, seccion.ancla
            assert f'src="/static/{captura}"' in seccion.html, seccion.ancla
            assert Path(app.static_folder, captura).is_file(), captura


def test_indiceDelMarkdownEnlazaCadaHerramienta():
    texto = documentacion.RUTA_DOCUMENTACION.read_text(encoding="utf-8")

    for anclas in ANCLAS_CATALOGO.values():
        for ancla in anclas:
            assert f"](#{ancla})" in texto


def test_paginaDocumentacionMuestraTodo(cliente):
    respuesta = cliente.get("/documentacion")
    html = respuesta.get_data(as_text=True)

    assert respuesta.status_code == 200
    assert html.count('class="documentacionHerramienta"') == sum(map(len, ANCLAS_CATALOGO.values()))
    assert 'href="/json-prog/diff-json"' in html


def test_paginaHerramientaMuestraSoloSuSeccion(cliente):
    html = cliente.get("/archivos/verificar-hash").get_data(as_text=True)

    assert "Como funciona y cuando usarla" not in html
    assert html.count('class="documentacionHerramienta"') == 1
    cabecera = html[html.index('<header class="cabeceraHerramienta">'):]
    cabecera = cabecera[:cabecera.index("</header>")]
    assert cabecera.index('id="botonDocumentacion"') < cabecera.index('class="enlaceVolver"')
    assert 'id="documentacion" aria-labelledby="botonDocumentacion" hidden>' in html
    assert "img/documentacion/archivos/verificar-hash.webp?v=" in html
    assert "img/documentacion/archivos/generar-hashes.webp" not in html
    assert 'href="/documentacion#archivos-verificar-hash"' in html


def test_pieEnlazaLaDocumentacion(cliente):
    assert 'class="enlaceDocumentacion" href="/documentacion"' in cliente.get("/").get_data(as_text=True)


def test_sinArchivoLasPaginasSiguenFuncionando(cliente, monkeypatch, tmp_path):
    monkeypatch.setattr("app.documentacion", documentacion.Documentacion(tmp_path / "no-existe.md"))

    assert cliente.get("/documentacion").status_code == 200
    respuesta = cliente.get("/archivos/verificar-hash")
    assert respuesta.status_code == 200
    assert 'id="documentacion"' not in respuesta.get_data(as_text=True)


def test_releeElArchivoCuandoCambia(tmp_path):
    ruta = tmp_path / "doc.md"
    ruta.write_text('<a id="a"></a>\n## Uno\n', encoding="utf-8")
    leida = documentacion.Documentacion(ruta)
    assert [categoria.titulo for categoria in leida.categorias(_urlDePrueba)] == ["Uno"]

    ruta.write_text('<a id="a"></a>\n## Uno\n<a id="b"></a>\n## Dos\n', encoding="utf-8")
    os.utime(ruta, ns=(1, 1))
    assert [categoria.titulo for categoria in leida.categorias(_urlDePrueba)] == ["Uno", "Dos"]


@pytest.mark.parametrize("markdown, esperado", [
    ("Hola <script>x</script>", "<p>Hola &lt;script&gt;x&lt;/script&gt;</p>"),
    ("- `a|b` y **c**\n- d", "<ul><li><code>a|b</code> y <strong>c</strong></li><li>d</li></ul>"),
    ("[x](javascript:alert)", "<p>x</p>"),
    ("> uno\n> dos", '<p class="notaDocumentacion">uno dos</p>'),
    ("| sin | separador |", "<p>| sin | separador |</p>"),
    ("#sin espacio", "<p>#sin espacio</p>"),
])
def test_convertirBloques(markdown, esperado):
    assert documentacion.convertirBloques(markdown.split("\n"), _urlDePrueba) == esperado


def test_tablaConBarraEscapada():
    html = documentacion.convertirBloques(["| A | B |", "| --- | --- |", r"| x \| y | z |"], _urlDePrueba)

    assert "<td>x | y</td><td>z</td>" in html
