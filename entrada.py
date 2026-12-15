"""Lectura y validacion de los datos que envia el cliente a las rutas /api/.

Centraliza lo que antes cada ruta hacia a mano con ``request.get_json(silent=True) or
request.form``: un cuerpo JSON que no es un objeto o un valor que no es texto llegaba a la
logica y terminaba en un 500.
"""
from flask import request

from config import Config
from limites_peticion import sinLimites


class EntradaInvalida(ValueError):
    """Los datos enviados por el cliente no tienen la forma esperada (se responde 400)."""


def _esUtf8Valido(texto: str) -> bool:
    """Indica si el texto se puede codificar en UTF-8.

    Un JSON puede traer "\\udcff" (sustituto suelto): Python lo acepta como str pero falla al
    codificarlo dentro de cada herramienta, y el usuario veia el mensaje crudo del codec.

    Args:
        texto: Valor recibido.

    Returns:
        False si contiene sustitutos sueltos.
    """
    try:
        texto.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


def _normalizarValor(nombre: str, valor: object, conservarTipos: bool) -> object:
    """Valida un valor recibido y, salvo que se pida conservarlo, lo convierte a texto.

    Args:
        nombre: Nombre del campo, para el mensaje de error.
        valor: Valor recibido por JSON o formulario.
        conservarTipos: Si es True, numeros y booleanos se devuelven tal cual.

    Returns:
        El valor como texto (o con su tipo original), o None si venia como null
        (equivale a campo ausente).

    Raises:
        EntradaInvalida: Si el valor es una lista u objeto, o un texto demasiado largo.
    """
    if valor is None:
        return None
    if isinstance(valor, (list, dict)):
        raise EntradaInvalida(f"El campo {nombre} debe ser un texto o un numero")
    texto = valor if isinstance(valor, str) else str(valor)
    if not _esUtf8Valido(texto):
        raise EntradaInvalida(f"El campo {nombre} contiene caracteres no validos (sustitutos UTF-16 sueltos)")
    if len(texto) > Config.maxCaracteresCampo and not sinLimites():
        raise EntradaInvalida(
            f"El campo {nombre} supera el maximo de {Config.maxCaracteresCampo} caracteres "
            "(ajustable en Ajustes > Limites o en config.ini con [limites] maxCaracteresCampo)"
        )
    return valor if conservarTipos else texto


def leerDatos(conservarTipos: bool = False) -> dict[str, object]:
    """Devuelve los campos de la peticion actual como un dict de textos.

    Acepta un cuerpo JSON (debe ser un objeto) o un formulario. Los numeros y booleanos se
    pasan a texto, y los null se descartan para que valga el valor por defecto de ``get``.
    Un cero numerico ya no se confunde con un campo vacio.

    Args:
        conservarTipos: Para las rutas que validan el tipo ellas mismas (BIP39 rechaza un
            numero donde espera texto): numeros y booleanos llegan sin convertir.

    Returns:
        Diccionario nombre -> texto con los campos recibidos.

    Raises:
        EntradaInvalida: Si el JSON no es un objeto, un valor es lista u objeto o un campo
            supera el maximo de caracteres.
    """
    cuerpo = request.get_json(silent=True)
    if cuerpo is None and request.is_json and request.get_data(cache=True):
        # un JSON roto se tomaba como formulario vacio y la herramienta respondia 200 con un
        # resultado vacio, como si hubiera funcionado
        raise EntradaInvalida("El cuerpo de la peticion no es un JSON valido")
    if cuerpo is None:
        origen = request.form.to_dict()
    elif isinstance(cuerpo, dict):
        origen = cuerpo
    else:
        raise EntradaInvalida("El cuerpo JSON debe ser un objeto con los campos de la herramienta")

    datos = {}
    for nombre, valor in origen.items():
        normalizado = _normalizarValor(str(nombre), valor, conservarTipos)
        if normalizado is not None:
            datos[str(nombre)] = normalizado
    return datos
