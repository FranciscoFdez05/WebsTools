import base64
import functools
import json
import re
import xml.dom.minidom
import xml.parsers.expat

import cssbeautifier
import jsbeautifier
from bs4 import BeautifulSoup

TECNICAS_OFUSCACION_JS = ("charcode", "base64", "hexadecimal")

# los embellecedores sangran cada nivel, asi que la salida (y el tiempo) crece con el cuadrado
# de la profundidad: "<div>" * 150000 no terminaba en minutos y "[" * 50000 agotaba la memoria.
# Medido: 6000 niveles tardan ~0,3 s y 450 KB de JS plano ~4 s.
MAX_PROFUNDIDAD_BEAUTIFY = 1000
MAX_CARACTERES_BEAUTIFY = 500_000
APERTURAS_CODIGO = {"{": 1, "[": 1, "(": 1, "}": -1, "]": -1, ")": -1}
EXPRESION_ETIQUETA_HTML = re.compile(r"<(/?)([A-Za-z][A-Za-z0-9-]*)[^>]*?(/?)>")
# elementos sin cierre: no abren un nivel aunque no lleven "/>"
ELEMENTOS_VACIOS_HTML = frozenset({
    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "param", "source", "track", "wbr",
})


def _sinDesbordarLaPila(funcion):
    """Convierte el RecursionError de una entrada muy anidada en un ValueError con mensaje claro.

    Un JSON, XML o HTML con miles de niveles agota la pila del parser y llegaba como un 500.
    """
    @functools.wraps(funcion)
    def envuelta(*argumentos, **claves):
        try:
            return funcion(*argumentos, **claves)
        except RecursionError:
            raise ValueError("El contenido esta demasiado anidado para procesarlo")
        except MemoryError:
            raise ValueError("El contenido es demasiado grande o anidado para procesarlo")
    return envuelta


def _profundidadCodigo(texto: str) -> int:
    """Calcula la profundidad maxima de llaves, corchetes y parentesis.

    Es una aproximacion (no ignora los que van dentro de cadenas o comentarios): basta para
    acotar el coste, y un falso positivo exige mas de MAX_PROFUNDIDAD_BEAUTIFY niveles.

    Args:
        texto: Codigo JavaScript o CSS.

    Returns:
        Profundidad maxima alcanzada.
    """
    profundidad = maxima = 0
    for caracter in texto:
        cambio = APERTURAS_CODIGO.get(caracter)
        if cambio:
            profundidad = max(profundidad + cambio, 0)
            maxima = max(maxima, profundidad)
    return maxima


def _profundidadHtml(texto: str) -> int:
    """Calcula la profundidad maxima aproximada de etiquetas HTML abiertas.

    Args:
        texto: Documento o fragmento HTML.

    Returns:
        Profundidad maxima alcanzada, sin contar elementos vacios ni autocerrados.
    """
    profundidad = maxima = 0
    for cierre, nombre, autocierre in EXPRESION_ETIQUETA_HTML.findall(texto):
        if cierre:
            profundidad = max(profundidad - 1, 0)
        elif not autocierre and nombre.lower() not in ELEMENTOS_VACIOS_HTML:
            profundidad += 1
            maxima = max(maxima, profundidad)
    return maxima


def _comprobarCosteBeautify(texto: str, profundidad: int) -> None:
    """Rechaza entradas cuyo embellecido bloquearia el servidor.

    Args:
        texto: Entrada del usuario.
        profundidad: Profundidad de anidamiento ya calculada.

    Raises:
        ValueError: Si el texto supera MAX_CARACTERES_BEAUTIFY o MAX_PROFUNDIDAD_BEAUTIFY.
    """
    if len(texto) > MAX_CARACTERES_BEAUTIFY:
        raise ValueError(f"El contenido supera el maximo de {MAX_CARACTERES_BEAUTIFY} caracteres para formatearlo")
    if profundidad > MAX_PROFUNDIDAD_BEAUTIFY:
        raise ValueError(f"El contenido tiene mas de {MAX_PROFUNDIDAD_BEAUTIFY} niveles de anidamiento y no se puede formatear")


@_sinDesbordarLaPila
def formatearJson(textoJson, indentacion=4):
    # la sangria hace que la salida crezca con el cuadrado de la profundidad: 20 KB de "[" daban
    # 380 MB de respuesta y 1,2 GB de pico de memoria
    if _profundidadCodigo(textoJson) > MAX_PROFUNDIDAD_BEAUTIFY:
        raise ValueError(f"El JSON tiene mas de {MAX_PROFUNDIDAD_BEAUTIFY} niveles de anidamiento y no se puede formatear")
    try:
        datos = json.loads(textoJson)
        return {"resultado": json.dumps(datos, indent=indentacion, ensure_ascii=False, sort_keys=False)}
    except ValueError as error:
        # JSONDecodeError es un ValueError, igual que el limite de digitos de los enteros enormes
        raise ValueError(f"JSON invalido: {error}")


def validarJson(textoJson):
    try:
        json.loads(textoJson)
        return {"valido": True, "error": None}
    except ValueError as error:
        return {"valido": False, "error": str(error)}
    except RecursionError:
        return {"valido": False, "error": "El JSON esta demasiado anidado para procesarlo"}


@_sinDesbordarLaPila
def minificarJson(textoJson):
    try:
        datos = json.loads(textoJson)
        return {"resultado": json.dumps(datos, separators=(",", ":"), ensure_ascii=False)}
    except ValueError as error:
        raise ValueError(f"JSON invalido: {error}")


@_sinDesbordarLaPila
def beautifyXml(textoXml):
    if not textoXml.strip():
        raise ValueError("Indica un XML")
    try:
        dom = xml.dom.minidom.parseString(textoXml)
    except xml.parsers.expat.ExpatError as error:
        raise ValueError(f"XML invalido: {error}")
    lineas = [linea for linea in dom.toprettyxml(indent="  ").split("\n") if linea.strip()]
    return {"resultado": "\n".join(lineas)}


@_sinDesbordarLaPila
def beautifyHtml(textoHtml):
    if not textoHtml.strip():
        raise ValueError("Indica un HTML")
    _comprobarCosteBeautify(textoHtml, _profundidadHtml(textoHtml))
    sopa = BeautifulSoup(textoHtml, "html.parser")
    return {"resultado": sopa.prettify()}


@_sinDesbordarLaPila
def beautifyCss(textoCss):
    if not textoCss.strip():
        raise ValueError("Indica un CSS")
    _comprobarCosteBeautify(textoCss, _profundidadCodigo(textoCss))
    return {"resultado": cssbeautifier.beautify(textoCss)}


@_sinDesbordarLaPila
def beautifyJavascript(textoJs):
    if not textoJs.strip():
        raise ValueError("Indica un JavaScript")
    _comprobarCosteBeautify(textoJs, _profundidadCodigo(textoJs))
    return {"resultado": jsbeautifier.beautify(textoJs)}


def ofuscarJavascript(textoJs, tecnica="charcode"):
    if not textoJs.strip():
        raise ValueError("Indica un JavaScript")
    if tecnica not in TECNICAS_OFUSCACION_JS:
        raise ValueError(f"Tecnica no valida. Usa una de: {', '.join(TECNICAS_OFUSCACION_JS)}")

    if tecnica == "charcode":
        # fromCharCode trabaja con unidades UTF-16: un caracter fuera del BMP (emoji) va como su
        # par sustituto; con ord() se truncaba a 16 bits y el codigo decodificado salia corrupto
        unidades = textoJs.encode("utf-16-le", errors="surrogatepass")
        codigos = ",".join(str(int.from_bytes(unidades[i:i + 2], "little")) for i in range(0, len(unidades), 2))
        resultado = f"eval(String.fromCharCode({codigos}));"
    elif tecnica == "hexadecimal":
        escapado = "".join(f"\\x{byte:02x}" for byte in textoJs.encode("utf-8"))
        resultado = f'eval(decodeURIComponent(escape("{escapado}")));'
    else:  # base64
        codificado = base64.b64encode(textoJs.encode("utf-8")).decode("ascii")
        resultado = f'eval(decodeURIComponent(escape(atob("{codificado}"))));'

    return {"resultado": resultado}
