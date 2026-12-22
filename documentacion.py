"""Documentacion de las herramientas: lee docs/DOCUMENTACION.md y lo convierte en HTML.

El Markdown es la unica fuente: GitHub lo muestra tal cual, /documentacion lo pinta entero y la
pagina de cada herramienta ensena solo su seccion. Se admite el subconjunto de Markdown que usa
ese archivo, sin dependencias nuevas: "Actualizar ahora" trae el codigo con git pull pero no
instala paquetes, y una biblioteca que faltase dejaria la app sin arrancar.

Estructura que espera del archivo::

    ## Nombre de la categoria          (precedido de <a id="archivos"></a>)
    ### Nombre de la herramienta       (precedido de <a id="archivos-verificar-hash"></a>)
    #### Apartado, parrafos, listas, tablas, notas (>) e imagenes
"""

import logging
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from html import escape
from pathlib import Path

logger = logging.getLogger(__name__)

RUTA_DOCUMENTACION = Path(__file__).resolve().parent / "docs" / "DOCUMENTACION.md"
# el .md enlaza las capturas con una ruta relativa a docs/, que es la que entiende GitHub
PREFIJO_ESTATICOS = "../static/"

_ANCLA = re.compile(r'^<a id="([a-z0-9-]+)"></a>$')
_TITULO = re.compile(r"^(#{1,4}) (.+)$")
_IMAGEN = re.compile(r"^!\[([^\]]*)\]\(([^)\s]+)\)$")
_SEPARADOR_TABLA = re.compile(r"^\|(\s*:?-+:?\s*\|)+$")
_CODIGO = re.compile(r"(`[^`]+`)")
_ENLACE = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_NEGRITA = re.compile(r"\*\*(.+?)\*\*")


@dataclass
class SeccionHerramienta:
    """Documentacion de una herramienta: su ancla, su titulo y el HTML de su contenido."""

    ancla: str
    titulo: str
    html: str = ""


@dataclass
class SeccionCategoria:
    """Una categoria con sus herramientas, en el orden en que aparecen en el archivo."""

    ancla: str
    titulo: str
    html: str = ""
    herramientas: list[SeccionHerramienta] = field(default_factory=list)


def _enLinea(texto: str) -> str:
    """Codigo, negrita y enlaces de una linea; todo lo demas sale escapado."""
    partes = []
    for trozo in _CODIGO.split(texto):
        if len(trozo) > 2 and trozo.startswith("`") and trozo.endswith("`"):
            partes.append(f"<code>{escape(trozo[1:-1])}</code>")
            continue
        html = _NEGRITA.sub(r"<strong>\1</strong>", escape(trozo))
        partes.append(_ENLACE.sub(_enlace, html))
    return "".join(partes)


def _enlace(coincidencia: re.Match) -> str:
    texto, destino = coincidencia.groups()
    # solo anclas y http(s): el archivo es del repositorio, pero un javascript: no tiene sentido aqui
    if not destino.startswith(("#", "https://", "http://")):
        return texto
    externo = "" if destino.startswith("#") else ' target="_blank" rel="noopener noreferrer"'
    return f'<a href="{destino}"{externo}>{texto}</a>'


def _celdas(linea: str) -> list[str]:
    # \| es una barra literal dentro de la celda, igual que en GitHub
    return [celda.strip().replace("\\|", "|") for celda in re.split(r"(?<!\\)\|", linea.strip()[1:-1])]


def _tabla(lineas: list[str]) -> str:
    cabecera = "".join(f"<th>{_enLinea(celda)}</th>" for celda in _celdas(lineas[0]))
    filas = "".join(
        "<tr>" + "".join(f"<td>{_enLinea(celda)}</td>" for celda in _celdas(linea)) + "</tr>"
        for linea in lineas[2:]
    )
    return f'<div class="tablaDocumentacion"><table><thead><tr>{cabecera}</tr></thead><tbody>{filas}</tbody></table></div>'


def _imagen(alt: str, ruta: str, urlEstatico: Callable[[str], str]) -> str:
    url = urlEstatico(ruta.removeprefix(PREFIJO_ESTATICOS)) if ruta.startswith(PREFIJO_ESTATICOS) else ruta
    return (
        f'<a class="capturaDocumentacion" href="{escape(url)}" target="_blank" rel="noopener">'
        f'<img src="{escape(url)}" alt="{escape(alt)}" loading="lazy"></a>'
    )


def convertirBloques(lineas: list[str], urlEstatico: Callable[[str], str]) -> str:
    """Convierte a HTML las lineas de una seccion.

    Args:
        lineas: Lineas de Markdown sin los titulos de categoria y herramienta.
        urlEstatico: Funcion que da la URL de un archivo a partir de su ruta dentro de static/.

    Returns:
        El HTML de la seccion, con todo el texto escapado.
    """
    salida: list[str] = []
    posicion = 0

    def tomarMientras(condicion: Callable[[str], bool]) -> list[str]:
        nonlocal posicion
        inicio = posicion
        while posicion < len(lineas) and condicion(lineas[posicion]):
            posicion += 1
        return lineas[inicio:posicion]

    while posicion < len(lineas):
        linea = lineas[posicion]
        if not linea.strip():
            posicion += 1
        elif titulo := _TITULO.match(linea):
            nivel = len(titulo.group(1))
            salida.append(f"<h{nivel}>{_enLinea(titulo.group(2))}</h{nivel}>")
            posicion += 1
        elif imagen := _IMAGEN.match(linea):
            salida.append(_imagen(*imagen.groups(), urlEstatico))
            posicion += 1
        elif linea.startswith("|") and posicion + 1 < len(lineas) and _SEPARADOR_TABLA.match(lineas[posicion + 1]):
            salida.append(_tabla(tomarMientras(lambda actual: actual.startswith("|"))))
        elif linea.startswith("- "):
            elementos = tomarMientras(lambda actual: actual.startswith("- "))
            salida.append("<ul>" + "".join(f"<li>{_enLinea(elemento[2:])}</li>" for elemento in elementos) + "</ul>")
        elif linea.startswith(">"):
            nota = " ".join(actual.lstrip("> ") for actual in tomarMientras(lambda actual: actual.startswith(">")))
            salida.append(f'<p class="notaDocumentacion">{_enLinea(nota)}</p>')
        else:
            # la primera linea entra siempre: asi una tabla sin separador sale como texto y no
            # deja el bucle parado en la misma posicion
            parrafo = [linea]
            posicion += 1
            parrafo += tomarMientras(lambda actual: bool(actual.strip()) and not actual.startswith(("#", "|", "- ", ">", "![")))
            salida.append(f"<p>{_enLinea(' '.join(parrafo))}</p>")
    return "\n".join(salida)


def interpretar(texto: str, urlEstatico: Callable[[str], str]) -> list[SeccionCategoria]:
    """Divide el Markdown en categorias y herramientas y convierte cada seccion.

    Lo que va antes de la primera categoria (titulo e indice para GitHub) no se devuelve: la
    pagina de la app tiene su propio indice.

    Args:
        texto: Contenido completo de DOCUMENTACION.md.
        urlEstatico: Funcion que da la URL de un archivo a partir de su ruta dentro de static/.

    Returns:
        Las categorias en el orden del archivo.
    """
    categorias: list[SeccionCategoria] = []
    seccion: SeccionCategoria | SeccionHerramienta | None = None
    pendientes: list[str] = []
    ancla = ""

    def cerrar() -> None:
        if seccion is not None:
            seccion.html = convertirBloques(pendientes, urlEstatico)
        pendientes.clear()

    for linea in texto.splitlines():
        if coincidencia := _ANCLA.match(linea):
            ancla = coincidencia.group(1)
        elif ancla and linea.startswith("## "):
            cerrar()
            seccion = SeccionCategoria(ancla, linea[3:].strip())
            categorias.append(seccion)
            ancla = ""
        elif ancla and categorias and linea.startswith("### "):
            cerrar()
            seccion = SeccionHerramienta(ancla, linea[4:].strip())
            categorias[-1].herramientas.append(seccion)
            ancla = ""
        else:
            pendientes.append(linea)
    cerrar()
    return categorias


class Documentacion:
    """Documentacion ya convertida, que se relee solo cuando cambia el archivo."""

    def __init__(self, ruta: Path = RUTA_DOCUMENTACION) -> None:
        self._ruta = ruta
        self._marca: int | None = None
        self._categorias: list[SeccionCategoria] = []

    def categorias(self, urlEstatico: Callable[[str], str]) -> list[SeccionCategoria]:
        """Categorias documentadas, o una lista vacia si el archivo no se puede leer."""
        try:
            marca = self._ruta.stat().st_mtime_ns
            if marca != self._marca:
                self._categorias = interpretar(self._ruta.read_text(encoding="utf-8"), urlEstatico)
                self._marca = marca
        except (OSError, UnicodeDecodeError) as error:
            # sin documentacion las herramientas siguen funcionando: no merece un error 500
            logger.warning("No se pudo leer la documentacion: %s", error)
            return []
        return self._categorias

    def herramienta(self, categoriaSlug: str, toolSlug: str, urlEstatico: Callable[[str], str]) -> SeccionHerramienta | None:
        """Seccion de una herramienta, o None si no esta documentada."""
        ancla = f"{categoriaSlug}-{toolSlug}"
        return next(
            (seccion for categoria in self.categorias(urlEstatico) for seccion in categoria.herramientas if seccion.ancla == ancla),
            None,
        )


documentacion = Documentacion()
