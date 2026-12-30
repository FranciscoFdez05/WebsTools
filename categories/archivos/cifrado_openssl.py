"""Formato de ``openssl enc -pbkdf2 -md sha256``: ``Salted__`` | sal (8) | AES-CBC con PKCS#7.

No autentica el contenido: es el formato mas facil de leer desde otros programas, no el mas seguro.
"""

import base64
import binascii
import os

from cryptography.hazmat.primitives import hashes, padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from .cifrado_comun import ERROR_CONTRASENA

FIRMA = b"Salted__"
# la firma en Base64, como la deja ``openssl enc -a``
FIRMA_BASE64 = b"U2FsdGVkX1"
TAMANO_SAL = 8
TAMANO_BLOQUE = 16


def _cifrador(contrasena: bytes, sal: bytes, bytesClave: int, iteraciones: int) -> Cipher:
    material = PBKDF2HMAC(hashes.SHA256(), bytesClave + TAMANO_BLOQUE, sal, iteraciones).derive(contrasena)
    return Cipher(algorithms.AES(material[:bytesClave]), modes.CBC(material[bytesClave:]))


def cifrar(datos: bytes, contrasena: bytes, bytesClave: int, iteraciones: int) -> bytes:
    """Cifra como ``openssl enc -aes-N-cbc -pbkdf2 -iter iteraciones``."""
    sal = os.urandom(TAMANO_SAL)
    relleno = padding.PKCS7(TAMANO_BLOQUE * 8).padder()
    cifrador = _cifrador(contrasena, sal, bytesClave, iteraciones).encryptor()
    return b"".join((FIRMA, sal, cifrador.update(relleno.update(datos) + relleno.finalize()), cifrador.finalize()))


def descifrar(archivo: bytes, contrasena: bytes, bytesClave: int, iteraciones: int) -> bytes:
    """Deshace ``cifrar``; admite tambien la salida en Base64 de ``openssl enc -a``.

    Raises:
        ValueError: Si la contrasena, el tamano de clave o las iteraciones no son los correctos.
    """
    if archivo.startswith(FIRMA_BASE64):
        try:
            archivo = base64.b64decode(b"".join(archivo.split()), validate=True)
        except binascii.Error as error:
            raise ValueError("El Base64 del archivo esta danado") from error
    inicio = len(FIRMA) + TAMANO_SAL
    cuerpo = archivo[inicio:]
    if not cuerpo or len(cuerpo) % TAMANO_BLOQUE:
        raise ValueError("El archivo cifrado esta incompleto")
    descifrador = _cifrador(contrasena, archivo[len(FIRMA):inicio], bytesClave, iteraciones).decryptor()
    relleno = padding.PKCS7(TAMANO_BLOQUE * 8).unpadder()
    try:
        return relleno.update(descifrador.update(cuerpo) + descifrador.finalize()) + relleno.finalize()
    except ValueError as error:
        raise ValueError(
            f"{ERROR_CONTRASENA}. En los archivos de OpenSSL deben coincidir tambien el formato (128 o 256) "
            "y las iteraciones; solo se admiten los creados con -pbkdf2 y SHA-256"
        ) from error
