"""Genera los iconos de herramienta como archivos SVG dentro de static/img/herramientas/.

Cada herramienta declara en su ``TOOLS`` un ``icono``: un dibujo de trazo en una rejilla de
24x24. Este script lo envuelve en una baldosa de 64x64 con el mismo degradado azul-violeta que
las ilustraciones de categoria (static/img/categorias), con el dibujo en blanco, un brillo
superior y una sombra suave, y lo guarda en ``static/img/herramientas/<categoria>/<slug>.svg``.
Tambien escribe ``_defecto.svg``, que usan las herramientas sin icono propio.

El ``icono`` del ``TOOLS`` sigue siendo la fuente: al cambiar o anadir uno, se vuelve a lanzar
el script. Los archivos generados se suben al repositorio para que la app no tenga que
generarlos al arrancar.

Solo biblioteca estandar.

Uso: python tools/generar_iconos_herramientas.py [directorio_de_salida]
"""

import logging
import sys
import xml.etree.ElementTree as ElementTree
from pathlib import Path
from typing import Iterable

RAIZ_PROYECTO = Path(__file__).resolve().parent.parent
SALIDA_POR_DEFECTO = RAIZ_PROYECTO / "static" / "img" / "herramientas"
NOMBRE_DEFECTO = "_defecto.svg"
SVG_NS = "http://www.w3.org/2000/svg"

# llave inglesa: el mismo dibujo que pintaban antes las tarjetas sin icono
GLIFO_POR_DEFECTO = '<path d="M14.7 6.3a4 4 0 0 0-5.4 5.4L3 18l3 3 6.3-6.3a4 4 0 0 0 5.4-5.4l-2.6 2.6-2.4-.6-.6-2.4z"/>'

# el glifo de 24x24 ocupa 40x40 centrado en la baldosa de 64: deja 12 de margen, como los
# dibujos de las categorias. Con escala 5/3 un trazo de 1.8 queda en 3 px, el mismo grosor
PLANTILLA_SVG = """<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64">
  <defs>
    <linearGradient id="fondo" x1="0" y1="0" x2="1" y2="1">
      <stop offset="0" stop-color="#5b8cff"/>
      <stop offset="1" stop-color="#8b5cf6"/>
    </linearGradient>
    <linearGradient id="brillo" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="#fff" stop-opacity="0.22"/>
      <stop offset="0.55" stop-color="#fff" stop-opacity="0"/>
    </linearGradient>
  </defs>
  <rect width="64" height="64" rx="16" fill="url(#fondo)"/>
  <rect width="64" height="64" rx="16" fill="url(#brillo)"/>
  <g transform="translate(12 13.4) scale(1.6667)" color="#3b2fa0" opacity="0.35" {atributos}>{glifo}</g>
  <g transform="translate(12 12) scale(1.6667)" color="#fff" {atributos}>{glifo}</g>
</svg>
"""
# color + currentColor: los puntos rellenos de algunos glifos (fill="currentColor") toman el
# color de cada capa; dentro de un <img> no hay color heredado de la pagina
ATRIBUTOS_TRAZO = 'fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"'

logger = logging.getLogger(__name__)


class GlifoInvalido(ValueError):
    """El ``icono`` de una herramienta no es un fragmento SVG bien formado."""


def validarGlifo(glifo: str) -> None:
    """Comprueba que un glifo es SVG bien formado y no esta vacio.

    Args:
        glifo: Fragmento de elementos SVG (path, circle, rect...) sin la etiqueta <svg>.

    Raises:
        GlifoInvalido: Si el fragmento no se puede parsear o no contiene ningun elemento.
    """
    try:
        raiz = ElementTree.fromstring(f'<svg xmlns="{SVG_NS}">{glifo}</svg>')
    except ElementTree.ParseError as error:
        raise GlifoInvalido(f"SVG mal formado: {error}") from error
    if len(raiz) == 0:
        raise GlifoInvalido("el glifo no contiene ningun elemento")


def construirIconoSvg(glifo: str) -> str:
    """Envuelve un glifo de trazo 24x24 en la baldosa con degradado de 64x64.

    Args:
        glifo: Fragmento SVG del ``icono`` de una herramienta.

    Returns:
        Documento SVG completo, listo para guardar.

    Raises:
        GlifoInvalido: Si el glifo no es SVG bien formado.
    """
    validarGlifo(glifo)
    return PLANTILLA_SVG.format(atributos=ATRIBUTOS_TRAZO, glifo=glifo)


def rutaIcono(destino: Path, categoriaSlug: str, toolSlug: str) -> Path:
    """Ruta del archivo de icono de una herramienta dentro del directorio de salida.

    Args:
        destino: Directorio raiz de los iconos (static/img/herramientas).
        categoriaSlug: Slug de la categoria, p. ej. "json-prog".
        toolSlug: Slug de la herramienta, p. ej. "verificar-hash".

    Returns:
        ``destino/<categoriaSlug>/<toolSlug>.svg``.
    """
    return destino / categoriaSlug / f"{toolSlug}.svg"


def _escribirSiCambia(ruta: Path, contenido: str) -> bool:
    # no reescribir lo que no cambia: la fecha de modificacion es la version de la URL del
    # estatico (urlEstatico) y tocarla invalidaria la cache del navegador sin motivo
    if ruta.is_file() and ruta.read_text(encoding="utf-8") == contenido:
        return False
    ruta.parent.mkdir(parents=True, exist_ok=True)
    ruta.write_text(contenido, encoding="utf-8", newline="\n")
    return True


def generarIconos(herramientas: Iterable[dict], destino: Path) -> int:
    """Escribe el SVG de cada herramienta y el icono por defecto.

    Args:
        herramientas: Diccionarios con ``categoriaSlug``, ``slug`` e ``icono`` (como los
            devuelve ``catalogo.obtenerHerramientas``). Un ``icono`` vacio usa el glifo por
            defecto.
        destino: Directorio raiz donde se guardan los iconos.

    Returns:
        Numero de archivos creados o modificados.

    Raises:
        GlifoInvalido: Si el icono de alguna herramienta no es SVG bien formado; el mensaje
            indica cual.
    """
    escritos = int(_escribirSiCambia(destino / NOMBRE_DEFECTO, construirIconoSvg(GLIFO_POR_DEFECTO)))
    for herramienta in herramientas:
        glifo = herramienta.get("icono") or GLIFO_POR_DEFECTO
        try:
            contenido = construirIconoSvg(glifo)
        except GlifoInvalido as error:
            raise GlifoInvalido(f"{herramienta['categoriaSlug']}/{herramienta['slug']}: {error}") from error
        ruta = rutaIcono(destino, herramienta["categoriaSlug"], herramienta["slug"])
        escritos += _escribirSiCambia(ruta, contenido)
    return escritos


def main(argumentos: list[str]) -> int:
    """Punto de entrada de linea de comandos.

    Args:
        argumentos: Argumentos sin el nombre del script; el primero, opcional, es el
            directorio de salida.

    Returns:
        Codigo de salida del proceso.
    """
    # el script vive en tools/: hace falta la raiz en el path para importar el catalogo
    sys.path.insert(0, str(RAIZ_PROYECTO))
    from catalogo import obtenerHerramientas

    destino = Path(argumentos[0]) if argumentos else SALIDA_POR_DEFECTO
    herramientas = obtenerHerramientas()
    try:
        escritos = generarIconos(herramientas, destino)
    except GlifoInvalido as error:
        logger.error("Icono invalido en %s", error)
        return 1
    logger.info("%d herramientas, %d archivos actualizados en %s", len(herramientas), escritos, destino)
    return 0


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    sys.exit(main(sys.argv[1:]))
