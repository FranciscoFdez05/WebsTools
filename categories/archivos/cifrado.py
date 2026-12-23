"""Cifrado y descifrado de archivos con contrasena.

Formato del archivo cifrado (.cifrado)::

    firma "WTSC" (4) | version (1) | sal (16) | nonce (12) | cuerpo cifrado con AES-256-GCM

El cuerpo lleva dentro la longitud del nombre original (2), el nombre y los datos. La cabecera va
como datos asociados: si se altera un solo byte del archivo, el descifrado falla en vez de
devolver un contenido manipulado. La version fija tambien los parametros de scrypt.
"""

import os
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .logic import _nombreSeguro

FIRMA_CIFRADO = b"WTSC"
VERSION_CIFRADO = 1
EXTENSION_CIFRADO = ".cifrado"
TAMANO_SAL = 16
TAMANO_NONCE = 12
TAMANO_ETIQUETA_GCM = 16
TAMANO_CABECERA = len(FIRMA_CIFRADO) + 1 + TAMANO_SAL + TAMANO_NONCE
BYTES_LONGITUD_NOMBRE = 2
# unos 128 MB y decimas de segundo por intento: encarece probar contrasenas a la fuerza
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1


def _derivarClave(contrasena: str, sal: bytes) -> bytes:
    # NFC: la misma tilde puede llegar como uno o dos caracteres segun el sistema del cliente
    normalizada = unicodedata.normalize("NFC", contrasena).encode("utf-8")
    return Scrypt(salt=sal, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(normalizada)


def cifrarArchivo(fileBytes: bytes, nombreOriginal: str, contrasena: str, confirmacion: str) -> tuple[str, bytes]:
    """Cifra un archivo con una contrasena.

    Args:
        fileBytes: Contenido del archivo.
        nombreOriginal: Nombre con el que se subio; se guarda cifrado para restaurarlo.
        contrasena: Contrasena de la que sale la clave.
        confirmacion: La contrasena repetida: una errata dejaria el archivo irrecuperable.

    Returns:
        El nombre del archivo cifrado y su contenido.

    Raises:
        ValueError: Si falta algun dato, las contrasenas no coinciden o el archivo es demasiado grande.
    """
    if not fileBytes:
        raise ValueError("El archivo esta vacio")
    if not contrasena:
        raise ValueError("Falta la contrasena")
    if not confirmacion:
        raise ValueError("Repite la contrasena para cifrar: si tuviera una errata no podrias recuperar el archivo")
    if contrasena != confirmacion:
        raise ValueError("Las contrasenas no coinciden")

    nombre = _nombreSeguro(nombreOriginal)
    nombreBytes = nombre.encode("utf-8")
    sal, nonce = os.urandom(TAMANO_SAL), os.urandom(TAMANO_NONCE)
    cabecera = FIRMA_CIFRADO + bytes([VERSION_CIFRADO]) + sal + nonce
    cuerpo = len(nombreBytes).to_bytes(BYTES_LONGITUD_NOMBRE, "big") + nombreBytes + fileBytes
    try:
        cifrado = AESGCM(_derivarClave(contrasena, sal)).encrypt(nonce, cuerpo, cabecera)
    except OverflowError as error:
        raise ValueError("El archivo es demasiado grande para cifrarlo: el maximo son 2 GB") from error
    return nombre + EXTENSION_CIFRADO, cabecera + cifrado


def descifrarArchivo(fileBytes: bytes, contrasena: str) -> tuple[str, bytes]:
    """Recupera un archivo cifrado con ``cifrarArchivo``.

    Args:
        fileBytes: Contenido del archivo cifrado.
        contrasena: Contrasena con la que se cifro.

    Returns:
        El nombre original y el contenido descifrado.

    Raises:
        ValueError: Si no es un archivo de esta herramienta, la contrasena no es la correcta o
            el archivo se ha modificado.
    """
    if not fileBytes:
        raise ValueError("El archivo esta vacio")
    if not contrasena:
        raise ValueError("Falta la contrasena")
    if not fileBytes.startswith(FIRMA_CIFRADO):
        raise ValueError("El archivo no se cifro con esta herramienta")
    if len(fileBytes) < TAMANO_CABECERA + BYTES_LONGITUD_NOMBRE + TAMANO_ETIQUETA_GCM:
        raise ValueError("El archivo cifrado esta incompleto")
    version = fileBytes[len(FIRMA_CIFRADO)]
    if version != VERSION_CIFRADO:
        raise ValueError(f"Version de archivo cifrado no soportada ({version})")

    cabecera = fileBytes[:TAMANO_CABECERA]
    nonce = cabecera[-TAMANO_NONCE:]
    sal = cabecera[-TAMANO_NONCE - TAMANO_SAL:-TAMANO_NONCE]
    try:
        cuerpo = AESGCM(_derivarClave(contrasena, sal)).decrypt(nonce, fileBytes[TAMANO_CABECERA:], cabecera)
    except InvalidTag as error:
        raise ValueError("Contrasena incorrecta o archivo danado") from error
    except OverflowError as error:
        raise ValueError("El archivo es demasiado grande para descifrarlo: el maximo son 2 GB") from error

    inicioDatos = BYTES_LONGITUD_NOMBRE + int.from_bytes(cuerpo[:BYTES_LONGITUD_NOMBRE], "big")
    # quien conoce la contrasena puede fabricar el archivo a mano: el nombre se vuelve a limpiar
    nombre = _nombreSeguro(cuerpo[BYTES_LONGITUD_NOMBRE:inicioDatos].decode("utf-8", errors="replace"))
    return nombre, cuerpo[inicioDatos:]
