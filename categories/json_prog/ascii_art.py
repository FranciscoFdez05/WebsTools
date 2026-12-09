"""Texto a ASCII Art: dibuja un texto con letras grandes usando fuentes FIGlet.

Las fuentes vienen con pyfiglet. El formulario las muestra con un nombre legible ("ANSI Shadow")
y aqui se traducen al identificador de pyfiglet ("ansi_shadow").
"""

import re

import pyfiglet

FUENTE_POR_DEFECTO = "ANSI Shadow"
ANCHO_POR_DEFECTO = 120
ANCHO_MINIMO = 20
ANCHO_MAXIMO = 300
# la salida multiplica la entrada: cada letra son decenas (o cientos) de caracteres de dibujo
MAX_CARACTERES_TEXTO = 200
MAX_LINEAS_TEXTO = 10
ALINEACIONES = {"izquierda": "left", "centro": "center", "derecha": "right"}

# tablas Unicode enormes: solo cargarlas cuesta entre 1 y 5,5 s de CPU por peticion (medido);
# el resto de fuentes baja de 0,1 s
FUENTES_LENTAS = frozenset({
    "ascii9", "ascii12", "bigascii9", "bigascii12", "bigmono9", "bigmono12",
    "mono9", "mono12", "smascii9", "smascii12", "smmono9", "smmono12",
})
_SIGLAS = frozenset({"amc", "ansi", "ascii", "dos", "js", "lcd"})


def _nombreVisible(identificador: str) -> str:
    """Convierte el identificador de una fuente en un nombre legible.

    Args:
        identificador: Nombre interno de pyfiglet, p. ej. ``ansi_shadow``.

    Returns:
        Nombre para el formulario, p. ej. ``ANSI Shadow``.
    """
    palabras = re.split(r"_+", identificador.strip("_"))
    return " ".join(palabra.upper() if palabra in _SIGLAS else palabra[:1].upper() + palabra[1:] for palabra in palabras)


def _construirFuentes() -> dict[str, str]:
    """Relaciona el nombre visible de cada fuente con su identificador de pyfiglet.

    Returns:
        Diccionario ``{nombreVisible: identificador}`` en orden alfabetico.
    """
    fuentes: dict[str, str] = {}
    for identificador in sorted(set(pyfiglet.FigletFont.getFonts()) - FUENTES_LENTAS):
        nombre = _nombreVisible(identificador)
        # "bubble" y "bubble__" son fuentes distintas con el mismo nombre visible
        fuentes[f"{nombre} (2)" if nombre in fuentes else nombre] = identificador
    return dict(sorted(fuentes.items(), key=lambda par: par[0].lower()))


FUENTES = _construirFuentes()


def _validarTexto(texto: str) -> str:
    """Normaliza los saltos de linea y comprueba los limites del texto.

    Args:
        texto: Texto tal como llega del formulario.

    Returns:
        Texto listo para dibujar.

    Raises:
        ValueError: Si esta vacio o supera el maximo de caracteres o de lineas.
    """
    normalizado = (texto or "").replace("\r\n", "\n").replace("\r", "\n").replace("\t", " ").strip("\n")
    if not normalizado.strip():
        raise ValueError("Escribe un texto")
    if len(normalizado) > MAX_CARACTERES_TEXTO:
        raise ValueError(f"El texto supera el maximo de {MAX_CARACTERES_TEXTO} caracteres")
    if normalizado.count("\n") >= MAX_LINEAS_TEXTO:
        raise ValueError(f"El texto supera el maximo de {MAX_LINEAS_TEXTO} lineas")
    return normalizado


def _validarAncho(ancho: int | str) -> int:
    """Comprueba que el ancho es un entero dentro de los limites.

    Args:
        ancho: Columnas, como numero o como texto del formulario.

    Returns:
        Ancho en columnas.

    Raises:
        ValueError: Si no es un entero o queda fuera de rango.
    """
    try:
        columnas = int(ancho)
    except (TypeError, ValueError):
        raise ValueError("El ancho debe ser un numero entero")
    if not ANCHO_MINIMO <= columnas <= ANCHO_MAXIMO:
        raise ValueError(f"El ancho debe estar entre {ANCHO_MINIMO} y {ANCHO_MAXIMO} columnas")
    return columnas


def generarAsciiArt(
    texto: str,
    fuente: str = FUENTE_POR_DEFECTO,
    ancho: int | str = ANCHO_POR_DEFECTO,
    alineacion: str = "izquierda",
) -> dict:
    """Dibuja un texto en ASCII Art.

    Args:
        texto: Texto a dibujar; cada salto de linea empieza una fila nueva.
        fuente: Nombre visible de la fuente, una clave de ``FUENTES``.
        ancho: Columnas maximas; lo que no cabe pasa a la fila siguiente.
        alineacion: Una clave de ``ALINEACIONES``.

    Returns:
        El dibujo en ``resultado`` y, en ``omitidos``, los caracteres que la fuente no tiene.

    Raises:
        ValueError: Si algun parametro no es valido o la fuente no puede dibujar el texto.
    """
    if fuente not in FUENTES:
        raise ValueError("Fuente no valida. Elige una de la lista")
    if alineacion not in ALINEACIONES:
        raise ValueError(f"Alineacion no valida. Usa una de: {', '.join(ALINEACIONES)}")
    textoValido = _validarTexto(texto)
    columnas = _validarAncho(ancho)

    figlet = pyfiglet.Figlet(font=FUENTES[fuente], width=columnas, justify=ALINEACIONES[alineacion])
    try:
        dibujo = figlet.renderText(textoValido)
    except pyfiglet.CharNotPrinted:
        raise ValueError("Alguna letra de esta fuente no cabe en el ancho indicado. Aumentalo o elige otra fuente")

    if not dibujo.strip():
        raise ValueError("Esta fuente no tiene los caracteres del texto. Elige otra")

    # pyfiglet se salta en silencio lo que la fuente no tiene (en muchas, la ñ y las tildes)
    omitidos = sorted({caracter for caracter in textoValido if caracter != "\n" and ord(caracter) not in figlet.Font.chars})
    lineas = [linea.rstrip() for linea in dibujo.rstrip().split("\n")]
    return {"resultado": "\n".join(lineas), "omitidos": omitidos}
