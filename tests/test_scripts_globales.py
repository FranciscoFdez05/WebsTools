"""Tests de los scripts de static/js: nombres globales que se pisan entre archivos."""

import re
from collections import Counter
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parent.parent
_SCRIPT = re.compile(r"""<script(?P<atributos>[^>]*)src="\{\{ urlEstatico\('(?P<ruta>js/[^']+)'\) \}\}"[^>]*>""")
# sin sangria = nivel superior del archivo, que en un script clasico es el ambito global
_DECLARACION_GLOBAL = re.compile(r"^(?:async )?(?:function\*?|const|let|var|class) (\w+)", re.MULTILINE)


def _scriptsClasicos(plantilla: str) -> list[str]:
    """Rutas de los scripts de una plantilla que comparten ambito global (los que no son modulos)."""
    html = (RAIZ / "templates" / plantilla).read_text(encoding="utf-8")
    return [script["ruta"] for script in _SCRIPT.finditer(html) if 'type="module"' not in script["atributos"]]


@pytest.mark.parametrize("plantilla", ["index.html", "categoria.html", "herramienta.html", "ajustes.html"])
def test_scriptsClasicosNoRepitenNombresGlobales(plantilla: str) -> None:
    rutas = _scriptsClasicos("base.html") + _scriptsClasicos(plantilla)
    assert "js/actualizacion.js" in rutas
    nombres = Counter(
        nombre
        for ruta in rutas
        for nombre in _DECLARACION_GLOBAL.findall((RAIZ / "static" / ruta).read_text(encoding="utf-8"))
    )
    assert [nombre for nombre, veces in nombres.items() if veces > 1] == []
