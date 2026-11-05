"""Generacion y lectura de frases mnemotecnicas BIP39.

La codificacion en puntos es la de las placas metalicas de respaldo: cada palabra se representa
con su numero en el diccionario (de 1 a 2048) escrito en binario sobre 12 puntos, que valen
1, 2, 4... 2048 de izquierda a derecha.

La contrasena y la clave que acompanan a cada frase no forman parte de BIP39: se derivan de la
semilla con HKDF y solo esta herramienta las reproduce.
"""

import base64
import hashlib
import os
import re
import unicodedata
from functools import lru_cache
from typing import Callable

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

PALABRAS_POR_FRASE = (12, 15, 18, 21, 24)
CANTIDADES_FRASES = tuple(range(1, 11))
IDIOMAS = {"ingles": "bip39_english.txt", "espanol": "bip39_spanish.txt"}
IDIOMA_POR_DEFECTO = "ingles"

TAMANO_DICCIONARIO = 2048
PUNTOS_POR_PALABRA = 12
BITS_POR_PALABRA = 11
BITS_POR_BYTE = 8
BYTES_ENTROPIA_SISTEMA = 32
BYTES_SEMILLA = 64
ITERACIONES_SEMILLA = 2048
BYTES_CONTRASENA = 18
BYTES_CLAVE = 32

# etiquetas de las fuentes externas, en el orden fijo en el que se mezclan
FUENTES_EXTERNAS = {
    "usuario": "Texto aportado por el usuario (dados, monedas o texto libre)",
    "navegador": "Generador del navegador (crypto.getRandomValues)",
    "movimiento": "Movimiento del raton y pulsaciones capturados en el navegador",
}
FUENTE_SISTEMA = "Generador del sistema del servidor (os.urandom)"

_DOMINIO_MEZCLA = b"webstools/bip39/mezcla-entropia/v1"
_INFO_CONTRASENA = b"webstools/bip39/contrasena/v1"
_INFO_CLAVE = b"webstools/bip39/clave/v1"
_SEPARADOR_NUMEROS = re.compile(r"[\s,;]+")

NOTA_DERIVADOS = (
    "La contrasena y la clave se derivan de la semilla con HKDF-SHA256. No son estandar BIP39: "
    "se regeneran con esta herramienta, la misma frase y la misma passphrase, pero una cartera "
    "no las reproduce."
)


@lru_cache(maxsize=None)
def obtenerPalabras(idioma: str) -> tuple[str, ...]:
    """Devuelve el diccionario BIP39 de un idioma, normalizado en NFC para mostrarlo.

    Args:
        idioma: Clave de `IDIOMAS`.

    Returns:
        Las 2048 palabras en el orden oficial.

    Raises:
        ValueError: Si el idioma no esta soportado.
        RuntimeError: Si el archivo del diccionario esta danado.
    """
    if idioma not in IDIOMAS:
        raise ValueError(f"Idioma no soportado: {idioma}")

    ruta = os.path.join(os.path.dirname(__file__), IDIOMAS[idioma])
    with open(ruta, encoding="utf-8") as archivo:
        palabras = tuple(unicodedata.normalize("NFC", linea) for linea in archivo.read().split())

    # una lista incompleta daria frases incompatibles sin ningun error visible
    if len(palabras) != TAMANO_DICCIONARIO or len(set(palabras)) != TAMANO_DICCIONARIO:
        raise RuntimeError(f"Diccionario BIP39 danado: {IDIOMAS[idioma]}")
    return palabras


def numeroAPuntos(numero: int) -> list[int]:
    """Convierte un numero de palabra en sus 12 puntos.

    Args:
        numero: Numero de la palabra, de 1 a 2048.

    Returns:
        Lista de 12 valores 0 o 1, de izquierda a derecha.

    Example:
        >>> numeroAPuntos(3)
        [1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
    """
    return [(numero >> bit) & 1 for bit in range(PUNTOS_POR_PALABRA)]


def _bitsChecksum(numeroBytes: int) -> int:
    return numeroBytes * BITS_POR_BYTE // 32


def _entropiaAIndices(entropia: bytes) -> list[int]:
    bitsChecksum = _bitsChecksum(len(entropia))
    checksum = hashlib.sha256(entropia).digest()[0] >> (BITS_POR_BYTE - bitsChecksum)
    valor = (int.from_bytes(entropia, "big") << bitsChecksum) | checksum

    numeroPalabras = (len(entropia) * BITS_POR_BYTE + bitsChecksum) // BITS_POR_PALABRA
    mascara = TAMANO_DICCIONARIO - 1
    return [(valor >> (BITS_POR_PALABRA * desplazamiento)) & mascara for desplazamiento in range(numeroPalabras - 1, -1, -1)]


def _checksumEsValido(indices: list[int]) -> bool:
    valor = 0
    for indice in indices:
        valor = (valor << BITS_POR_PALABRA) | indice

    numeroBytes = len(indices) * BITS_POR_PALABRA * 32 // 33 // BITS_POR_BYTE
    bitsChecksum = _bitsChecksum(numeroBytes)
    entropia = (valor >> bitsChecksum).to_bytes(numeroBytes, "big")
    return _entropiaAIndices(entropia) == indices


def _describirPalabras(indices: list[int], palabras: tuple[str, ...]) -> list[dict]:
    return [
        {
            "posicion": posicion,
            "numero": indice + 1,
            "palabra": palabras[indice],
            "puntos": numeroAPuntos(indice + 1),
        }
        for posicion, indice in enumerate(indices, start=1)
    ]


def entropiaAFrase(entropia: bytes, idioma: str = IDIOMA_POR_DEFECTO) -> str:
    """Codifica una entropia en su frase BIP39 con checksum.

    Args:
        entropia: Entre 16 y 32 bytes, en multiplos de 4.
        idioma: Clave de `IDIOMAS`.

    Returns:
        La frase, con las palabras separadas por espacios.

    Raises:
        ValueError: Si la longitud de la entropia no es valida o el idioma no esta soportado.
    """
    if len(entropia) not in {palabras * BITS_POR_PALABRA * 32 // 33 // BITS_POR_BYTE for palabras in PALABRAS_POR_FRASE}:
        raise ValueError("La entropia debe tener 16, 20, 24, 28 o 32 bytes")
    palabras = obtenerPalabras(idioma)
    return " ".join(palabras[indice] for indice in _entropiaAIndices(entropia))


def calcularSemilla(frase: str, passphrase: str = "") -> bytes:
    """Calcula la semilla BIP39 de 512 bits de una frase.

    Args:
        frase: Frase mnemotecnica.
        passphrase: Passphrase opcional de BIP39.

    Returns:
        Los 64 bytes de PBKDF2-HMAC-SHA512 con 2048 iteraciones.
    """
    # BIP39 exige NFKD: sin esto, una palabra con acento daria otra semilla segun su codificacion
    fraseNormalizada = unicodedata.normalize("NFKD", frase).encode("utf-8")
    sal = unicodedata.normalize("NFKD", "mnemonic" + passphrase).encode("utf-8")
    return hashlib.pbkdf2_hmac("sha512", fraseNormalizada, sal, ITERACIONES_SEMILLA, BYTES_SEMILLA)


def _derivarDeSemilla(semilla: bytes, info: bytes, longitud: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=longitud, salt=None, info=info).derive(semilla)


def derivarSecretos(semilla: bytes) -> dict[str, str]:
    """Deriva de la semilla una contrasena y una clave de 256 bits independientes.

    Args:
        semilla: Semilla BIP39.

    Returns:
        Diccionario con `contrasena`, `claveHex` y `claveBase64`. La clave en Base64 sirve
        directamente en las herramientas de cifrado AES.
    """
    # etiquetas info distintas: conocer una de las salidas no revela nada sobre la otra
    bytesContrasena = _derivarDeSemilla(semilla, _INFO_CONTRASENA, BYTES_CONTRASENA)
    clave = _derivarDeSemilla(semilla, _INFO_CLAVE, BYTES_CLAVE)
    return {
        "contrasena": base64.urlsafe_b64encode(bytesContrasena).decode("ascii"),
        "claveHex": clave.hex(),
        "claveBase64": base64.b64encode(clave).decode("ascii"),
    }


def _mezclarEntropia(entropiaSistema: bytes, aportes: list[bytes], numeroBytes: int) -> bytes:
    """Combina las fuentes con SHA-256, de modo que un aporte malo no debilite el resultado."""
    resumen = hashlib.sha256(_DOMINIO_MEZCLA)
    for fuente in (entropiaSistema, *aportes):
        # el prefijo de longitud evita que dos repartos distintos de los mismos bytes coincidan
        resumen.update(len(fuente).to_bytes(8, "big"))
        resumen.update(fuente)
    return resumen.digest()[:numeroBytes]


def _aEntero(valor: object, permitidos: tuple[int, ...], nombre: str) -> int:
    try:
        numero = int(valor)
    except (TypeError, ValueError):
        raise ValueError(f"{nombre} invalido") from None
    if numero not in permitidos:
        raise ValueError(f"{nombre} no soportado: {numero}")
    return numero


def _aTexto(valor: object, nombre: str) -> str:
    # por JSON puede llegar cualquier tipo, y normalizar o codificar otro que no sea str fallaria con un 500
    if not isinstance(valor, str):
        raise ValueError(f"{nombre} debe ser texto")
    return valor


def generarFrases(
    numeroPalabras: object = 12,
    cantidad: object = 1,
    idioma: str = IDIOMA_POR_DEFECTO,
    aportes: dict[str, str] | None = None,
    passphrase: str = "",
    generadorAleatorio: Callable[[int], bytes] = os.urandom,
) -> dict:
    """Genera frases BIP39 independientes con sus puntos, semilla y secretos derivados.

    Args:
        numeroPalabras: Palabras por frase, uno de `PALABRAS_POR_FRASE`.
        cantidad: Numero de frases, uno de `CANTIDADES_FRASES`.
        idioma: Clave de `IDIOMAS`.
        aportes: Entropia externa por fuente, con claves de `FUENTES_EXTERNAS`.
        passphrase: Passphrase opcional de BIP39; forma parte de la semilla y de lo derivado.
        generadorAleatorio: Fuente de bytes aleatorios; inyectable para los tests.

    Returns:
        Diccionario con los parametros usados, las fuentes de entropia y la lista `frases`.

    Raises:
        ValueError: Si algun parametro no es valido.
    """
    numeroPalabras = _aEntero(numeroPalabras, PALABRAS_POR_FRASE, "Numero de palabras")
    cantidad = _aEntero(cantidad, CANTIDADES_FRASES, "Cantidad de frases")
    idioma = _aTexto(idioma, "El idioma")
    passphrase = _aTexto(passphrase, "La passphrase")
    aportes = aportes or {}
    palabras = obtenerPalabras(idioma)

    aportesUsados = {
        fuente: _aTexto(aportes.get(fuente, ""), f"La fuente {fuente}").encode("utf-8")
        for fuente in FUENTES_EXTERNAS
        if aportes.get(fuente, "") != ""
    }
    numeroBytes = numeroPalabras * BITS_POR_PALABRA * 32 // 33 // BITS_POR_BYTE

    frases = []
    for numero in range(1, cantidad + 1):
        # una lectura nueva del generador por frase: el mismo aporte no las vuelve dependientes
        entropia = _mezclarEntropia(generadorAleatorio(BYTES_ENTROPIA_SISTEMA), list(aportesUsados.values()), numeroBytes)
        indices = _entropiaAIndices(entropia)
        frase = " ".join(palabras[indice] for indice in indices)
        semilla = calcularSemilla(frase, passphrase)
        frases.append({
            "numero": numero,
            "frase": frase,
            "palabras": _describirPalabras(indices, palabras),
            "entropiaHex": entropia.hex(),
            "semillaHex": semilla.hex(),
            **derivarSecretos(semilla),
        })

    return {
        "numeroPalabras": numeroPalabras,
        "entropiaBits": numeroBytes * BITS_POR_BYTE,
        "idioma": idioma,
        "fuentesEntropia": [FUENTE_SISTEMA, *(FUENTES_EXTERNAS[fuente] for fuente in aportesUsados)],
        "notaDerivados": NOTA_DERIVADOS,
        "frases": frases,
    }


def _analizarNumeros(numeros: str) -> list[int]:
    fragmentos = [fragmento for fragmento in _SEPARADOR_NUMEROS.split(numeros.strip()) if fragmento]
    if not fragmentos:
        raise ValueError("Rellena los puntos de al menos una palabra")
    if len(fragmentos) > max(PALABRAS_POR_FRASE):
        raise ValueError(f"Una frase BIP39 tiene como maximo {max(PALABRAS_POR_FRASE)} palabras")

    valores = []
    for posicion, fragmento in enumerate(fragmentos, start=1):
        if not (fragmento.isascii() and fragmento.isdigit()):
            raise ValueError(f"Palabra {posicion}: '{fragmento}' no es un numero")
        valor = int(fragmento)
        if valor == 0:
            raise ValueError(f"Palabra {posicion}: no tiene ningun punto marcado")
        if valor > TAMANO_DICCIONARIO:
            raise ValueError(f"Palabra {posicion}: el numero {valor} no existe, el maximo es {TAMANO_DICCIONARIO}")
        valores.append(valor)
    return valores


def leerPuntos(numeros: str, idioma: str = IDIOMA_POR_DEFECTO) -> dict:
    """Traduce los numeros de palabra de una rejilla de puntos a su frase.

    Args:
        numeros: Numeros de 1 a 2048 separados por espacios, comas o punto y coma.
        idioma: Clave de `IDIOMAS`.

    Returns:
        Diccionario con la frase, sus palabras y `checksumValido`, que es None si el numero de
        palabras no corresponde a una frase BIP39 completa.

    Raises:
        ValueError: Si algun numero no es valido o el idioma no esta soportado.
    """
    numeros = _aTexto(numeros, "Los numeros de palabra")
    idioma = _aTexto(idioma, "El idioma")
    palabras = obtenerPalabras(idioma)
    indices = [valor - 1 for valor in _analizarNumeros(numeros)]

    if len(indices) not in PALABRAS_POR_FRASE:
        checksumValido = None
        mensaje = "Palabras traducidas. El checksum solo se comprueba con 12, 15, 18, 21 o 24 palabras."
    elif _checksumEsValido(indices):
        checksumValido = True
        mensaje = "Frase BIP39 valida."
    else:
        checksumValido = False
        mensaje = "El checksum no coincide: hay algun punto mal marcado o el orden o el idioma no son los correctos."

    return {
        "frase": " ".join(palabras[indice] for indice in indices),
        "numeroPalabras": len(indices),
        "idioma": idioma,
        "checksumValido": checksumValido,
        "mensaje": mensaje,
        "palabras": _describirPalabras(indices, palabras),
    }
